//! TLS 1.3 client handshake for browser-shaped ClientHellos and REALITY (RFC 8446, T-01).
//!
//! The handshake writes the ClientHello produced by [`super::hello`], sends the middlebox
//! compatibility CCS, parses ServerHello and verifies the encrypted server flight
//! (EncryptedExtensions, Certificate, CertificateVerify, Finished) before sending the client
//! Finished. Certificate verification is pluggable: REALITY uses [`RealitySettings`] and the
//! HMAC-SHA512 certificate signature plus the optional ML-DSA-65 `pqv` extension (ADR-0011);
//! a generic handshake requires a caller-supplied [`CertificateVerifier`] and fails closed
//! when none is configured. Only TLS 1.3 cipher suites (AES-128-GCM/SHA-256,
//! AES-256-GCM/SHA-384, ChaCha20-Poly1305/SHA-256) and certificate keys/signatures Ed25519
//! and ECDSA P-256 SHA-256 are implemented, along with ML-DSA-65 for plain TLS.

use std::sync::Arc;

use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519Key};
use ordonnanz_core::crypto::pq::{ML_DSA_65_SIGNATURE_LEN, MlDsa65SigningKey, MlDsa65VerifyingKey};
use ordonnanz_protocols::reality::{RealityPqv, verify_reality_certificate};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256Key};
use sha2::Digest as _;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::TlsError;
use super::hello::{
    ClientHelloConfig, ClientHelloMaterial, FingerprintProfile, GROUP_X25519,
    GROUP_X25519_MLKEM768, RealityHello, SIG_ML_DSA_65, VERSION_TLS13,
    build_client_hello_for_authentication,
};
use super::keys::{
    CipherSuite, MAX_CIPHERTEXT_LEN, TrafficKeys, derive_application_secrets,
    derive_handshake_secrets, finished_verify_data,
};
use super::stream::TlsClientStream;

pub(super) const RECORD_CCS: u8 = 0x14;
const RECORD_ALERT: u8 = 0x15;
pub(super) const RECORD_HANDSHAKE: u8 = 0x16;
const RECORD_APPLICATION_DATA: u8 = 0x17;

pub(super) const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
pub(super) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(super) const HS_CERTIFICATE: u8 = 11;
pub(super) const HS_CERTIFICATE_VERIFY: u8 = 15;
pub(super) const HS_FINISHED: u8 = 20;

pub(super) const SIG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub(super) const SIG_ED25519: u16 = 0x0807;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const CERTIFICATE_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";

/// Inputs available to a certificate verifier when the server certificate arrives.
#[derive(Debug, Clone, Copy)]
pub struct VerificationTranscript<'a> {
    /// The raw ClientHello handshake message, including REALITY's sealed session id.
    pub client_hello: &'a [u8],
    /// The raw ServerHello handshake message.
    pub server_hello: &'a [u8],
    /// The SNI server name requested by the client.
    pub server_name: &'a str,
}

/// Verifies the server's end-entity certificate. Implementations must fail closed.
pub trait CertificateVerifier: Send + Sync {
    /// Verify the DER-encoded leaf certificate with the handshake transcript context.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Certificate`] (or a REALITY error) when verification fails.
    fn verify(
        &self,
        end_entity_der: &[u8],
        transcript: &VerificationTranscript<'_>,
    ) -> Result<(), TlsError>;
}

/// Authenticate the server by pinning the SHA-256 fingerprint of its DER leaf certificate.
#[derive(Clone)]
pub struct PinnedCertificateVerifier {
    expected_sha256: [u8; 32],
}

impl std::fmt::Debug for PinnedCertificateVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinnedCertificateVerifier")
            .finish_non_exhaustive()
    }
}

impl PinnedCertificateVerifier {
    /// Pin a DER-encoded server certificate.
    pub fn new(expected_der: impl Into<Vec<u8>>) -> Self {
        Self::from_sha256(sha2::Sha256::digest(expected_der.into()).into())
    }

    /// Pin the SHA-256 fingerprint of the exact DER-encoded server certificate.
    pub const fn from_sha256(expected_sha256: [u8; 32]) -> Self {
        Self { expected_sha256 }
    }
}

impl CertificateVerifier for PinnedCertificateVerifier {
    fn verify(
        &self,
        end_entity_der: &[u8],
        _transcript: &VerificationTranscript<'_>,
    ) -> Result<(), TlsError> {
        let actual: [u8; 32] = sha2::Sha256::digest(end_entity_der).into();
        let matches: bool = self.expected_sha256.ct_eq(&actual).into();
        if matches {
            Ok(())
        } else {
            Err(TlsError::Certificate(
                "server certificate does not match the pinned certificate".to_string(),
            ))
        }
    }
}

/// REALITY client parameters needed by the handshake.
#[derive(Debug, Clone)]
pub struct RealitySettings {
    /// 32-byte REALITY X25519 public key (`pbk`).
    pub public_key: [u8; 32],
    /// 8-byte short id (`sid`), zero-padded on the right.
    pub short_id: [u8; 8],
    /// Optional decoded ML-DSA-65 verification key (`pqv` / `mldsa65Verify`).
    pub pqv: Option<RealityPqv>,
}

/// How to run a TLS 1.3 client handshake.
#[derive(Clone)]
pub struct TlsClientConfig {
    /// SNI server name.
    pub server_name: String,
    /// ClientHello fingerprint profile.
    pub fingerprint: FingerprintProfile,
    /// ALPN protocols offered, in preference order.
    pub alpn: Vec<String>,
    /// REALITY parameters (selects REALITY certificate verification).
    pub reality: Option<RealitySettings>,
    /// Certificate verifier for non-REALITY connections; required when `reality` is `None`.
    pub verifier: Option<Arc<dyn CertificateVerifier>>,
    /// Require the peer to select the hybrid key exchange before application data is sent.
    pub require_hybrid_key_exchange: bool,
}

impl std::fmt::Debug for TlsClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsClientConfig")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("alpn", &self.alpn)
            .field("reality", &self.reality.is_some())
            .field("verifier", &self.verifier.is_some())
            .field(
                "require_hybrid_key_exchange",
                &self.require_hybrid_key_exchange,
            )
            .finish()
    }
}

impl TlsClientConfig {
    /// Configuration with the profile's default ALPN (`h2`, `http/1.1`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] when the server name or ALPN is invalid.
    pub fn new(
        server_name: impl Into<String>,
        fingerprint: FingerprintProfile,
    ) -> Result<Self, TlsError> {
        let hello = ClientHelloConfig::new(server_name, fingerprint)?;
        Ok(Self {
            server_name: hello.server_name,
            fingerprint,
            alpn: hello.alpn,
            reality: None,
            verifier: None,
            require_hybrid_key_exchange: false,
        })
    }

    /// Replace the ALPN offer.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] when the ALPN list is invalid.
    pub fn with_alpn(
        mut self,
        alpn: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, TlsError> {
        let hello = self.hello_config().with_alpn(alpn)?;
        self.alpn = hello.alpn;
        Ok(self)
    }

    /// Configure REALITY handshake verification.
    #[must_use]
    pub fn with_reality(mut self, reality: RealitySettings) -> Self {
        self.reality = Some(reality);
        self
    }

    /// Configure a certificate verifier for a non-REALITY handshake.
    #[must_use]
    pub fn with_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    fn hello_config(&self) -> ClientHelloConfig {
        ClientHelloConfig {
            server_name: self.server_name.clone(),
            fingerprint: self.fingerprint,
            alpn: self.alpn.clone(),
            reality: self.reality.as_ref().map(|reality| RealityHello {
                public_key: reality.public_key,
                short_id: reality.short_id,
            }),
        }
    }
}

/// The authenticated TLS 1.3 key exchange selected by the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKeyExchange {
    /// Classical X25519.
    X25519,
    /// A classical group other than X25519, observed on a verified TLS provider.
    OtherClassical,
    /// Hybrid X25519 and ML-KEM-768.
    X25519MlKem768,
}

/// Details observed after a successful TLS 1.3 handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSessionInfo {
    /// Negotiated cipher suite id.
    pub cipher_suite: u16,
    /// Key exchange authenticated by the completed handshake.
    pub key_exchange: TlsKeyExchange,
    /// Signature scheme authenticated by the server's TLS CertificateVerify message.
    pub certificate_verify_scheme: u16,
    /// Whether a configured REALITY ML-DSA-65 certificate extension verified.
    pub reality_pqv_verified: bool,
    /// Selected ALPN protocol, if the server sent one.
    pub alpn: Option<String>,
    /// The SNI server name.
    pub server_name: String,
    /// Whether REALITY certificate verification was used.
    pub reality_verified: bool,
    /// Total handshake transcript length in bytes.
    pub handshake_bytes: usize,
}

/// Run the TLS 1.3 client handshake over `stream`.
///
/// `material` overrides ClientHello randomness for deterministic tests; pass `None` in
/// production to use operating-system randomness.
///
/// # Errors
///
/// Returns [`TlsError`] for invalid configuration, transport I/O failures, malformed or
/// unsupported server messages, a failed certificate check or a bad server Finished.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    config: &TlsClientConfig,
    material: Option<ClientHelloMaterial>,
) -> Result<(TlsClientStream<S>, TlsSessionInfo), TlsError> {
    let hello_config = config.hello_config();
    hello_config.validate()?;
    if config.reality.is_none() && config.verifier.is_none() {
        return Err(TlsError::Certificate(
            "no certificate verifier configured for a non-REALITY handshake".to_string(),
        ));
    }
    let offer_mldsa65 = config.reality.is_none();
    let built = build_client_hello_for_authentication(&hello_config, material, offer_mldsa65)?;
    write_plaintext_handshake(&mut stream, built.message()).await?;
    // Middlebox compatibility: a dummy ChangeCipherSpec after the first ClientHello.
    write_record(&mut stream, RECORD_CCS, 0x0303, &[1]).await?;
    stream.flush().await?;

    let mut plain_buffer = Vec::new();
    let hello_message = read_plaintext_handshake_message(&mut stream, &mut plain_buffer).await?;
    if hello_message.kind != HS_SERVER_HELLO {
        return Err(TlsError::Malformed(format!(
            "expected ServerHello, received handshake type {}",
            hello_message.kind
        )));
    }
    let server_hello_raw = hello_message.raw;
    let server_hello_body = hello_message.body;
    if !plain_buffer.is_empty() {
        return Err(TlsError::Malformed(
            "unexpected trailing plaintext handshake bytes after ServerHello".to_string(),
        ));
    }
    let server_hello =
        parse_server_hello(&server_hello_raw, &server_hello_body, built.session_id())?;
    let cipher = server_hello.cipher;
    let hash = cipher.hash();
    let (key_exchange, shared_secret) = match server_hello.key_share_group {
        GROUP_X25519_MLKEM768 => (
            TlsKeyExchange::X25519MlKem768,
            built
                .hybrid_shared_secret(&server_hello.key_share)?
                .to_vec(),
        ),
        GROUP_X25519 if config.require_hybrid_key_exchange => {
            return Err(TlsError::HybridKeyExchangeRequired);
        }
        GROUP_X25519 => (
            TlsKeyExchange::X25519,
            built
                .x25519_shared_secret(&server_hello.key_share)?
                .to_vec(),
        ),
        other => {
            return Err(TlsError::Unsupported(format!(
                "server key share group {other:#06x}"
            )));
        }
    };
    let transcript_hash = hash.digest(&[built.message(), &server_hello_raw]);
    let secrets = derive_handshake_secrets(hash, &shared_secret, &transcript_hash)?;
    let mut read_keys = TrafficKeys::derive(hash, cipher, &secrets.server_handshake_secret)?;
    let mut write_keys = TrafficKeys::derive(hash, cipher, &secrets.client_handshake_secret)?;

    let mut transcript = Vec::new();
    transcript.extend_from_slice(built.message());
    transcript.extend_from_slice(&server_hello_raw);

    let mut selected_alpn = None;
    let mut leaf_der = None;
    let mut parsed_leaf = None;
    let mut authenticated_scheme = None;
    let mut pending_encrypted = Vec::new();
    let mut stage = 0_u8; // 0 EE, 1 Certificate, 2 CertificateVerify, 3 Finished

    loop {
        let HandshakeMessage {
            kind,
            raw: message_raw,
            body,
        } = read_encrypted_handshake_message(&mut stream, &mut read_keys, &mut pending_encrypted)
            .await?;
        match kind {
            HS_ENCRYPTED_EXTENSIONS if stage == 0 => {
                selected_alpn = parse_encrypted_extensions(&body, &config.alpn)?;
                transcript.extend_from_slice(&message_raw);
                stage = 1;
            }
            HS_CERTIFICATE if stage == 1 => {
                let certificates = parse_certificate_message(&body)?;
                let leaf = certificates.into_iter().next().ok_or_else(|| {
                    TlsError::Certificate("server sent no certificate".to_string())
                })?;
                parsed_leaf = Some(parse_certificate(&leaf)?);
                leaf_der = Some(leaf);
                transcript.extend_from_slice(&message_raw);
                stage = 2;
            }
            HS_CERTIFICATE_VERIFY if stage == 2 => {
                let (scheme, signature) = parse_certificate_verify(&body)?;
                if scheme == SIG_ML_DSA_65 && !offer_mldsa65 {
                    return Err(TlsError::Unsupported(
                        "server selected an unoffered CertificateVerify signature scheme".into(),
                    ));
                }
                let certificate = parsed_leaf.as_ref().ok_or_else(|| {
                    TlsError::Malformed("CertificateVerify before Certificate".to_string())
                })?;
                let transcript_hash_so_far = hash.digest(&[&transcript]);
                let signed = certificate_verify_content(&transcript_hash_so_far);
                verify_certificate_verify(certificate, scheme, signature, &signed)?;
                let transcript_view = VerificationTranscript {
                    client_hello: built.message(),
                    server_hello: &server_hello_raw,
                    server_name: &config.server_name,
                };
                let leaf = leaf_der.as_ref().ok_or_else(|| {
                    TlsError::Malformed("CertificateVerify without Certificate".to_string())
                })?;
                if let Some(reality) = &config.reality {
                    let auth_key = *built.reality_auth_key().ok_or_else(|| {
                        TlsError::Crypto("REALITY auth key missing from ClientHello".to_string())
                    })?;
                    let verifier = RealityVerifier {
                        auth_key,
                        pqv: reality.pqv.clone(),
                    };
                    verifier.verify(leaf, &transcript_view)?;
                } else {
                    let verifier = config.verifier.as_ref().ok_or_else(|| {
                        TlsError::Certificate("no certificate verifier configured".to_string())
                    })?;
                    verifier.verify(leaf, &transcript_view)?;
                }
                authenticated_scheme = Some(scheme);
                transcript.extend_from_slice(&message_raw);
                stage = 3;
            }
            HS_FINISHED if stage == 3 => {
                if body.len() != hash.output_len() {
                    return Err(TlsError::Malformed(format!(
                        "server Finished is {} bytes, expected {}",
                        body.len(),
                        hash.output_len()
                    )));
                }
                let transcript_hash_so_far = hash.digest(&[&transcript]);
                let expected = finished_verify_data(
                    hash,
                    &secrets.server_handshake_secret,
                    &transcript_hash_so_far,
                )?;
                let matches: bool = expected.as_slice().ct_eq(&body).into();
                if !matches {
                    return Err(TlsError::FinishedMismatch);
                }
                transcript.extend_from_slice(&message_raw);
                break;
            }
            HS_NEW_SESSION_TICKET => {
                return Err(TlsError::Malformed(
                    "NewSessionTicket before the handshake finished".to_string(),
                ));
            }
            other => {
                return Err(TlsError::Malformed(format!(
                    "unexpected handshake message type {other} at stage {stage}"
                )));
            }
        }
    }
    if !pending_encrypted.is_empty() {
        return Err(TlsError::Malformed(
            "unexpected handshake bytes after server Finished".to_string(),
        ));
    }

    let application_transcript_hash = hash.digest(&[&transcript]);
    let (client_application_secret, server_application_secret) =
        derive_application_secrets(hash, &secrets.master_secret, &application_transcript_hash)?;
    let client_transcript_hash = hash.digest(&[&transcript]);
    let verify_data = finished_verify_data(
        hash,
        &secrets.client_handshake_secret,
        &client_transcript_hash,
    )?;
    let client_finished = encode_handshake_message(HS_FINISHED, &verify_data)?;
    write_encrypted_record(
        &mut stream,
        &mut write_keys,
        RECORD_HANDSHAKE,
        &client_finished,
    )
    .await?;

    let read_application = TrafficKeys::derive(hash, cipher, &server_application_secret)?;
    let write_application = TrafficKeys::derive(hash, cipher, &client_application_secret)?;
    let info = TlsSessionInfo {
        cipher_suite: cipher.id(),
        key_exchange,
        certificate_verify_scheme: authenticated_scheme.ok_or_else(|| {
            TlsError::Malformed("server finished without an authenticated signature scheme".into())
        })?,
        reality_pqv_verified: config
            .reality
            .as_ref()
            .is_some_and(|reality| reality.pqv.is_some()),
        alpn: selected_alpn,
        server_name: config.server_name.clone(),
        reality_verified: config.reality.is_some(),
        handshake_bytes: transcript.len(),
    };
    let tls_stream = TlsClientStream::new(stream, read_application, write_application);
    Ok((tls_stream, info))
}

struct ParsedServerHello {
    cipher: CipherSuite,
    key_share_group: u16,
    key_share: Vec<u8>,
}

fn parse_server_hello(
    raw: &[u8],
    body: &[u8],
    expected_session_id: &[u8; 32],
) -> Result<ParsedServerHello, TlsError> {
    if raw.first() != Some(&HS_SERVER_HELLO) {
        return Err(TlsError::Malformed(
            "message is not a ServerHello".to_string(),
        ));
    }
    if body.len() < 38 {
        return Err(TlsError::Malformed("ServerHello is truncated".to_string()));
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    if legacy_version != 0x0303 {
        return Err(TlsError::Malformed(format!(
            "ServerHello legacy version {legacy_version:#06x}"
        )));
    }
    let random = &body[2..34];
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(TlsError::Unsupported(
            "HelloRetryRequest is not supported".to_string(),
        ));
    }
    let session_id_len = usize::from(body[34]);
    if session_id_len != 32 || body.len() < 35 + session_id_len + 3 {
        return Err(TlsError::Malformed(
            "ServerHello session id does not match the ClientHello".to_string(),
        ));
    }
    if body[35..35 + session_id_len] != expected_session_id[..] {
        return Err(TlsError::Malformed(
            "ServerHello did not echo the ClientHello session id".to_string(),
        ));
    }
    let mut offset = 35 + session_id_len;
    let cipher_id = u16::from_be_bytes([body[offset], body[offset + 1]]);
    offset += 2;
    let cipher = CipherSuite::from_id(cipher_id).ok_or_else(|| {
        TlsError::Unsupported(format!("server selected cipher suite {cipher_id:#06x}"))
    })?;
    let compression = body[offset];
    offset += 1;
    if compression != 0 {
        return Err(TlsError::Malformed(format!(
            "ServerHello compression method {compression}"
        )));
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[offset], body[offset + 1]]));
    offset += 2;
    if body.len() < offset + extensions_len {
        return Err(TlsError::Malformed(
            "ServerHello extensions are truncated".to_string(),
        ));
    }
    let extensions_end = offset + extensions_len;
    let mut selected_version = None;
    let mut key_share = None;
    while offset < extensions_end {
        if extensions_end - offset < 4 {
            return Err(TlsError::Malformed(
                "truncated ServerHello extension".to_string(),
            ));
        }
        let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
        offset += 4;
        if extensions_end - offset < length {
            return Err(TlsError::Malformed(
                "truncated ServerHello extension body".to_string(),
            ));
        }
        let data = &body[offset..offset + length];
        offset += length;
        match ext_type {
            0x002b => {
                if data.len() != 2 {
                    return Err(TlsError::Malformed(
                        "malformed supported_versions in ServerHello".to_string(),
                    ));
                }
                selected_version = Some(u16::from_be_bytes([data[0], data[1]]));
            }
            0x0033 => {
                if data.len() < 4 {
                    return Err(TlsError::Malformed(
                        "malformed key_share in ServerHello".to_string(),
                    ));
                }
                let group = u16::from_be_bytes([data[0], data[1]]);
                let share_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
                if data.len() != 4 + share_len {
                    return Err(TlsError::Malformed(
                        "malformed key_share length in ServerHello".to_string(),
                    ));
                }
                key_share = Some((group, data[4..].to_vec()));
            }
            0x0029 => {
                return Err(TlsError::Unsupported(
                    "pre_shared_key was selected without an offer".to_string(),
                ));
            }
            _ => {}
        }
    }
    if selected_version != Some(VERSION_TLS13) {
        return Err(TlsError::Unsupported(format!(
            "server did not select TLS 1.3 (got {selected_version:?})"
        )));
    }
    let Some((key_share_group, key_share)) = key_share else {
        return Err(TlsError::Malformed(
            "ServerHello has no key_share extension".to_string(),
        ));
    };
    Ok(ParsedServerHello {
        cipher,
        key_share_group,
        key_share,
    })
}

fn parse_encrypted_extensions(
    body: &[u8],
    offered_alpn: &[String],
) -> Result<Option<String>, TlsError> {
    if body.len() < 2 {
        return Err(TlsError::Malformed(
            "EncryptedExtensions is truncated".to_string(),
        ));
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if body.len() != 2 + extensions_len {
        return Err(TlsError::Malformed(
            "EncryptedExtensions length mismatch".to_string(),
        ));
    }
    let mut offset = 2;
    let end = body.len();
    let mut selected_alpn = None;
    while offset < end {
        if end - offset < 4 {
            return Err(TlsError::Malformed(
                "truncated EncryptedExtensions extension".to_string(),
            ));
        }
        let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
        offset += 4;
        if end - offset < length {
            return Err(TlsError::Malformed(
                "truncated EncryptedExtensions body".to_string(),
            ));
        }
        let data = &body[offset..offset + length];
        offset += length;
        if ext_type == 0x0010 {
            if data.len() < 3 {
                return Err(TlsError::Malformed("malformed ALPN selection".to_string()));
            }
            let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
            if data.len() != 2 + list_len {
                return Err(TlsError::Malformed("malformed ALPN selection".to_string()));
            }
            let protocol_len = usize::from(data[2]);
            if protocol_len == 0 || data.len() != 3 + protocol_len {
                return Err(TlsError::Malformed("malformed ALPN selection".to_string()));
            }
            let protocol = std::str::from_utf8(&data[3..])
                .map_err(|_| TlsError::Malformed("ALPN is not UTF-8".to_string()))?
                .to_string();
            if !offered_alpn.contains(&protocol) {
                return Err(TlsError::Unsupported(format!(
                    "server selected unoffered ALPN {protocol:?}"
                )));
            }
            selected_alpn = Some(protocol);
        }
    }
    Ok(selected_alpn)
}

fn parse_certificate_message(body: &[u8]) -> Result<Vec<Vec<u8>>, TlsError> {
    if body.is_empty() {
        return Err(TlsError::Malformed(
            "Certificate message is empty".to_string(),
        ));
    }
    let context_len = usize::from(body[0]);
    let mut offset = 1 + context_len;
    if offset > body.len() {
        return Err(TlsError::Malformed(
            "Certificate request context is truncated".to_string(),
        ));
    }
    let list_len = read_u24(body, &mut offset)?;
    if body.len() != offset + list_len {
        return Err(TlsError::Malformed(
            "Certificate list length mismatch".to_string(),
        ));
    }
    let end = offset + list_len;
    let mut certificates = Vec::new();
    while offset < end {
        let cert_len = read_u24(body, &mut offset)?;
        if end - offset < cert_len + 2 {
            return Err(TlsError::Malformed(
                "truncated certificate entry".to_string(),
            ));
        }
        certificates.push(body[offset..offset + cert_len].to_vec());
        offset += cert_len;
        let extensions_len = usize::from(u16::from_be_bytes([body[offset], body[offset + 1]]));
        offset += 2;
        if end - offset < extensions_len {
            return Err(TlsError::Malformed(
                "truncated certificate extensions".to_string(),
            ));
        }
        offset += extensions_len;
    }
    if certificates.is_empty() {
        return Err(TlsError::Certificate(
            "server certificate list is empty".to_string(),
        ));
    }
    Ok(certificates)
}

fn parse_certificate_verify(body: &[u8]) -> Result<(u16, &[u8]), TlsError> {
    if body.len() < 4 {
        return Err(TlsError::Malformed(
            "CertificateVerify is truncated".to_string(),
        ));
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let signature_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if body.len() != 4 + signature_len || signature_len == 0 {
        return Err(TlsError::Malformed(
            "CertificateVerify signature length mismatch".to_string(),
        ));
    }
    Ok((scheme, &body[4..]))
}

pub(super) enum CertificatePublicKey {
    Ed25519([u8; 32]),
    EcdsaP256(Vec<u8>),
    MlDsa65(Box<MlDsa65VerifyingKey>),
}

pub(super) struct ParsedCertificate {
    pub(super) public_key: CertificatePublicKey,
    signature: Vec<u8>,
    extension_signature: Option<Vec<u8>>,
}

/// DER content bytes of id-Ed25519 (`1.3.101.112`).
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// DER content bytes of id-ecPublicKey (`1.2.840.10045.2.1`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// DER content bytes of id-ML-DSA-65 (`2.16.840.1.101.3.4.3.18`) from RFC 9881.
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

struct DerReader<'a> {
    input: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    fn read_any(&mut self) -> Result<(u8, &'a [u8]), TlsError> {
        let tag = *self
            .input
            .first()
            .ok_or_else(|| TlsError::Certificate("truncated DER tag".to_string()))?;
        self.input = &self.input[1..];
        let length_byte = *self
            .input
            .first()
            .ok_or_else(|| TlsError::Certificate("truncated DER length".to_string()))?;
        self.input = &self.input[1..];
        let length = if length_byte < 0x80 {
            usize::from(length_byte)
        } else if length_byte == 0x80 {
            return Err(TlsError::Certificate(
                "indefinite DER length is not allowed".to_string(),
            ));
        } else {
            let count = usize::from(length_byte & 0x7f);
            if count == 0 || count > 4 || self.input.len() < count {
                return Err(TlsError::Certificate(
                    "malformed DER long-form length".to_string(),
                ));
            }
            let mut length = 0_usize;
            for byte in &self.input[..count] {
                length = (length << 8) | usize::from(*byte);
            }
            self.input = &self.input[count..];
            length
        };
        if self.input.len() < length {
            return Err(TlsError::Certificate("truncated DER value".to_string()));
        }
        let value = &self.input[..length];
        self.input = &self.input[length..];
        Ok((tag, value))
    }

    fn read_tlv(&mut self, expected_tag: u8) -> Result<&'a [u8], TlsError> {
        let (tag, value) = self.read_any()?;
        if tag != expected_tag {
            return Err(TlsError::Certificate(format!(
                "unexpected DER tag {tag:#04x}, expected {expected_tag:#04x}"
            )));
        }
        Ok(value)
    }
}

fn parse_bit_string(bits: &[u8]) -> Result<&[u8], TlsError> {
    let Some((&unused_bits, data)) = bits.split_first() else {
        return Err(TlsError::Certificate("empty DER BIT STRING".to_string()));
    };
    if unused_bits != 0 {
        return Err(TlsError::Certificate(format!(
            "DER BIT STRING has {unused_bits} unused bits, expected 0"
        )));
    }
    Ok(data)
}

pub(super) fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, TlsError> {
    let mut outer = DerReader::new(der);
    let certificate_body = outer.read_tlv(0x30)?;
    if !outer.is_empty() {
        return Err(TlsError::Certificate(
            "server certificate has trailing bytes".to_string(),
        ));
    }
    let mut certificate = DerReader::new(certificate_body);
    let tbs_certificate = certificate.read_tlv(0x30)?;
    let _signature_algorithm = certificate.read_tlv(0x30)?;
    let signature_bits = certificate.read_tlv(0x03)?;
    if !certificate.is_empty() {
        return Err(TlsError::Certificate(
            "server certificate has trailing fields".to_string(),
        ));
    }
    let signature = parse_bit_string(signature_bits)?.to_vec();

    let mut tbs = DerReader::new(tbs_certificate);
    if tbs.peek_tag() == Some(0xa0) {
        let _version = tbs.read_tlv(0xa0)?;
    }
    let _serial = tbs.read_tlv(0x02)?;
    let _signature = tbs.read_tlv(0x30)?;
    let _issuer = tbs.read_tlv(0x30)?;
    let _validity = tbs.read_tlv(0x30)?;
    let _subject = tbs.read_tlv(0x30)?;
    let subject_public_key_info = tbs.read_tlv(0x30)?;
    let mut extension_signature = None;
    while !tbs.is_empty() {
        let (tag, value) = tbs.read_any()?;
        match tag {
            // issuerUniqueID and subjectUniqueID are IMPLICIT BIT STRINGs.
            0x81 | 0x82 => {}
            // extensions [3] EXPLICIT Extensions
            0xa3 => {
                let mut explicit = DerReader::new(value);
                let extensions = explicit.read_tlv(0x30)?;
                if !explicit.is_empty() {
                    return Err(TlsError::Certificate(
                        "trailing bytes after certificate extensions".to_string(),
                    ));
                }
                let mut extension_list = DerReader::new(extensions);
                while !extension_list.is_empty() {
                    let extension = extension_list.read_tlv(0x30)?;
                    let mut fields = DerReader::new(extension);
                    let oid = fields.read_tlv(0x06)?;
                    if fields.peek_tag() == Some(0x01) {
                        let _critical = fields.read_tlv(0x01)?;
                    }
                    let extn_value = fields.read_tlv(0x04)?;
                    if !fields.is_empty() {
                        return Err(TlsError::Certificate(
                            "trailing bytes in certificate extension".to_string(),
                        ));
                    }
                    // REALITY places the ML-DSA-65 signature in the first (OID 0.0)
                    // extension; OID 0.0 encodes as the single content byte 0x00.
                    if oid.len() == 1 && oid[0] == 0 {
                        extension_signature = Some(extn_value.to_vec());
                    }
                }
            }
            other => {
                return Err(TlsError::Certificate(format!(
                    "unexpected field {other:#04x} in TBSCertificate"
                )));
            }
        }
    }

    let mut spki = DerReader::new(subject_public_key_info);
    let algorithm = spki.read_tlv(0x30)?;
    let public_key_bits = spki.read_tlv(0x03)?;
    if !spki.is_empty() {
        return Err(TlsError::Certificate(
            "trailing bytes in SubjectPublicKeyInfo".to_string(),
        ));
    }
    let mut algorithm_reader = DerReader::new(algorithm);
    let oid = algorithm_reader.read_tlv(0x06)?;
    let raw_key = parse_bit_string(public_key_bits)?;
    let public_key = if oid == OID_ED25519 {
        let key: [u8; 32] = raw_key.try_into().map_err(|_| {
            TlsError::Certificate("Ed25519 certificate key is not 32 bytes".to_string())
        })?;
        CertificatePublicKey::Ed25519(key)
    } else if oid == OID_EC_PUBLIC_KEY {
        CertificatePublicKey::EcdsaP256(raw_key.to_vec())
    } else if oid == OID_ML_DSA_65 {
        if !algorithm_reader.is_empty() {
            return Err(TlsError::Certificate(
                "ML-DSA-65 certificate algorithm parameters must be absent".into(),
            ));
        }
        let key = MlDsa65VerifyingKey::decode(raw_key).map_err(|_| {
            TlsError::Certificate("invalid ML-DSA-65 certificate public key".into())
        })?;
        CertificatePublicKey::MlDsa65(Box::new(key))
    } else {
        return Err(TlsError::Certificate(
            "unsupported server certificate key algorithm".to_string(),
        ));
    };

    Ok(ParsedCertificate {
        signature,
        public_key,
        extension_signature,
    })
}

pub(super) fn certificate_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20_u8; 64];
    content.extend_from_slice(CERTIFICATE_VERIFY_CONTEXT);
    content.push(0);
    content.extend_from_slice(transcript_hash);
    content
}

/// Sign the TLS 1.3 server CertificateVerify input with ML-DSA-65.
/// The transcript hash is the cipher suite's hash through the Certificate message.
///
/// # Errors
/// Refuses unsupported transcript hash lengths and signing errors.
pub fn sign_mldsa65_server_certificate_verify(
    signing_key: &MlDsa65SigningKey,
    transcript_hash: &[u8],
) -> Result<[u8; ML_DSA_65_SIGNATURE_LEN], TlsError> {
    if !matches!(transcript_hash.len(), 32 | 48) {
        return Err(TlsError::Crypto(
            "invalid TLS 1.3 transcript hash length".into(),
        ));
    }
    signing_key
        .sign(&certificate_verify_content(transcript_hash))
        .map_err(|_| TlsError::Crypto("ML-DSA-65 CertificateVerify signing failed".into()))
}

fn verify_certificate_verify(
    certificate: &ParsedCertificate,
    scheme: u16,
    signature: &[u8],
    signed: &[u8],
) -> Result<(), TlsError> {
    match scheme {
        SIG_ED25519 => {
            let CertificatePublicKey::Ed25519(key_bytes) = certificate.public_key else {
                return Err(TlsError::Certificate(
                    "Ed25519 CertificateVerify for a non-Ed25519 certificate".to_string(),
                ));
            };
            let key = Ed25519Key::from_bytes(&key_bytes)
                .map_err(|_| TlsError::Certificate("invalid Ed25519 public key".to_string()))?;
            let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| {
                TlsError::Certificate("Ed25519 signature is not 64 bytes".to_string())
            })?;
            let signature = Ed25519Signature::from_bytes(&sig_bytes);
            key.verify(signed, &signature).map_err(|_| {
                TlsError::Certificate("invalid Ed25519 CertificateVerify signature".to_string())
            })
        }
        SIG_ECDSA_SECP256R1_SHA256 => {
            let CertificatePublicKey::EcdsaP256(key_bytes) = &certificate.public_key else {
                return Err(TlsError::Certificate(
                    "ECDSA CertificateVerify for a non-ECDSA certificate".to_string(),
                ));
            };
            let key = P256Key::from_sec1_bytes(key_bytes)
                .map_err(|_| TlsError::Certificate("invalid P-256 public key".to_string()))?;
            let signature = P256Signature::from_der(signature)
                .map_err(|_| TlsError::Certificate("invalid DER ECDSA signature".to_string()))?;
            key.verify(signed, &signature).map_err(|_| {
                TlsError::Certificate("invalid ECDSA CertificateVerify signature".to_string())
            })
        }
        SIG_ML_DSA_65 => {
            let CertificatePublicKey::MlDsa65(key) = &certificate.public_key else {
                return Err(TlsError::Certificate(
                    "ML-DSA-65 CertificateVerify for a different certificate key algorithm".into(),
                ));
            };
            key.verify(signed, signature).map_err(|_| {
                TlsError::Certificate("invalid ML-DSA-65 CertificateVerify signature".into())
            })
        }
        other => Err(TlsError::Unsupported(format!(
            "CertificateVerify signature scheme {other:#06x}"
        ))),
    }
}

struct RealityVerifier {
    auth_key: [u8; 32],
    pqv: Option<RealityPqv>,
}

impl CertificateVerifier for RealityVerifier {
    fn verify(
        &self,
        end_entity_der: &[u8],
        transcript: &VerificationTranscript<'_>,
    ) -> Result<(), TlsError> {
        let certificate = parse_certificate(end_entity_der)?;
        let CertificatePublicKey::Ed25519(public_key) = certificate.public_key else {
            return Err(TlsError::Certificate(
                "REALITY server certificate does not carry an Ed25519 key".to_string(),
            ));
        };
        verify_reality_certificate(
            &self.auth_key,
            &public_key,
            &certificate.signature,
            transcript.client_hello,
            transcript.server_hello,
            self.pqv.as_ref(),
            certificate.extension_signature.as_deref(),
        )?;
        Ok(())
    }
}

pub(super) fn encode_handshake_message(kind: u8, body: &[u8]) -> Result<Vec<u8>, TlsError> {
    let length = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= 0x00ff_ffff)
        .ok_or(TlsError::HelloTooLarge)?;
    let mut message = Vec::with_capacity(4 + body.len());
    message.push(kind);
    message.push(((length >> 16) & 0xff) as u8);
    message.push(((length >> 8) & 0xff) as u8);
    message.push((length & 0xff) as u8);
    message.extend_from_slice(body);
    Ok(message)
}

pub(super) async fn write_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    kind: u8,
    version: u16,
    payload: &[u8],
) -> Result<(), TlsError> {
    let length = u16::try_from(payload.len())
        .map_err(|_| TlsError::Record("TLS record payload exceeds 65535 bytes".to_string()))?;
    let mut header = [0_u8; 5];
    header[0] = kind;
    header[1..3].copy_from_slice(&version.to_be_bytes());
    header[3..5].copy_from_slice(&length.to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(payload).await?;
    Ok(())
}

pub(super) async fn write_plaintext_handshake<S: AsyncWrite + Unpin>(
    stream: &mut S,
    message: &[u8],
) -> Result<(), TlsError> {
    let mut offset = 0;
    let mut first = true;
    while offset < message.len() {
        let end = (offset + 16_384).min(message.len());
        let version = if first { 0x0301 } else { 0x0303 };
        write_record(stream, RECORD_HANDSHAKE, version, &message[offset..end]).await?;
        first = false;
        offset = end;
    }
    Ok(())
}

pub(super) async fn write_encrypted_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    keys: &mut TrafficKeys,
    inner_type: u8,
    content: &[u8],
) -> Result<(), TlsError> {
    if content.len() > 16_384 {
        return Err(TlsError::Record(
            "handshake message exceeds one TLS record".to_string(),
        ));
    }
    let record = keys.encrypt_record(inner_type, content)?;
    stream.write_all(&record).await?;
    stream.flush().await?;
    Ok(())
}

struct WireRecord {
    kind: u8,
    payload: Vec<u8>,
}

async fn read_record<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<WireRecord>, TlsError> {
    let mut header = [0_u8; 5];
    let read = stream.read(&mut header[..1]).await?;
    if read == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[1..]).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            TlsError::Record("truncated TLS record header".to_string())
        } else {
            TlsError::Io(error)
        }
    })?;
    let kind = header[0];
    let version = u16::from_be_bytes([header[1], header[2]]);
    if version >> 8 != 0x03 {
        return Err(TlsError::Record(format!(
            "unsupported TLS record version {version:#06x}"
        )));
    }
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length > MAX_CIPHERTEXT_LEN {
        return Err(TlsError::Record(format!(
            "TLS record length {length} exceeds the limit"
        )));
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            TlsError::Record("truncated TLS record payload".to_string())
        } else {
            TlsError::Io(error)
        }
    })?;
    Ok(Some(WireRecord { kind, payload }))
}

fn alert_from_payload(payload: &[u8]) -> TlsError {
    if payload.len() != 2 {
        return TlsError::Record("TLS alert record must be exactly two bytes".to_string());
    }
    if payload[1] == 0 {
        return TlsError::Closed;
    }
    TlsError::Alert {
        level: payload[0],
        description: payload[1],
    }
}

pub(super) struct HandshakeMessage {
    pub(super) kind: u8,
    pub(super) raw: Vec<u8>,
    pub(super) body: Vec<u8>,
}

fn take_handshake_message(buffer: &mut Vec<u8>) -> Result<Option<HandshakeMessage>, TlsError> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let length =
        usize::from(buffer[1]) << 16 | usize::from(buffer[2]) << 8 | usize::from(buffer[3]);
    if length > 1 << 20 {
        return Err(TlsError::Malformed(format!(
            "handshake message length {length} exceeds the limit"
        )));
    }
    let total = 4 + length;
    if buffer.len() < total {
        return Ok(None);
    }
    let raw: Vec<u8> = buffer.drain(..total).collect();
    let kind = raw[0];
    let body = raw[4..].to_vec();
    Ok(Some(HandshakeMessage { kind, raw, body }))
}

pub(super) async fn read_plaintext_handshake_message<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
) -> Result<HandshakeMessage, TlsError> {
    loop {
        if let Some(message) = take_handshake_message(buffer)? {
            return Ok(message);
        }
        let record = read_record(stream).await?.ok_or(TlsError::Closed)?;
        match record.kind {
            RECORD_HANDSHAKE => {
                if buffer.len() + record.payload.len() > 1 << 20 {
                    return Err(TlsError::Malformed(
                        "plaintext handshake flight is too large".to_string(),
                    ));
                }
                buffer.extend_from_slice(&record.payload);
            }
            RECORD_CCS => {
                if record.payload != [1] {
                    return Err(TlsError::Record(
                        "malformed ChangeCipherSpec record".to_string(),
                    ));
                }
            }
            RECORD_ALERT => return Err(alert_from_payload(&record.payload)),
            other => {
                return Err(TlsError::Record(format!(
                    "unexpected plaintext record type {other:#x} before ServerHello"
                )));
            }
        }
    }
}

pub(super) async fn read_encrypted_handshake_message<S: AsyncRead + Unpin>(
    stream: &mut S,
    keys: &mut TrafficKeys,
    pending: &mut Vec<u8>,
) -> Result<HandshakeMessage, TlsError> {
    loop {
        if let Some(message) = take_handshake_message(pending)? {
            return Ok(message);
        }
        let record = read_record(stream).await?.ok_or(TlsError::Closed)?;
        match record.kind {
            RECORD_CCS => {
                if record.payload != [1] {
                    return Err(TlsError::Record(
                        "malformed ChangeCipherSpec record".to_string(),
                    ));
                }
            }
            RECORD_ALERT => return Err(alert_from_payload(&record.payload)),
            RECORD_APPLICATION_DATA => {
                let (inner_type, content) = keys.decrypt_record(record.kind, &record.payload)?;
                if pending.len() + content.len() > 1 << 20 {
                    return Err(TlsError::Malformed(
                        "encrypted handshake flight is too large".to_string(),
                    ));
                }
                match inner_type {
                    RECORD_HANDSHAKE => pending.extend_from_slice(&content),
                    RECORD_ALERT => return Err(alert_from_payload(&content)),
                    other => {
                        return Err(TlsError::Record(format!(
                            "unexpected inner TLS content type {other:#x} during handshake"
                        )));
                    }
                }
            }
            other => {
                return Err(TlsError::Record(format!(
                    "unexpected TLS record type {other:#x} during handshake"
                )));
            }
        }
    }
}

fn read_u24(body: &[u8], offset: &mut usize) -> Result<usize, TlsError> {
    if body.len() - *offset < 3 {
        return Err(TlsError::Malformed(
            "truncated 24-bit length in handshake message".to_string(),
        ));
    }
    let value = usize::from(body[*offset]) << 16
        | usize::from(body[*offset + 1]) << 8
        | usize::from(body[*offset + 2]);
    *offset += 3;
    Ok(value)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use ordonnanz_core::crypto::pq::MlDsa65SigningKey;
    use ordonnanz_protocols::reality::{
        certificate_hmac, certificate_hmac_transcript, decode_pqv, encode_pqv,
    };

    const MLDSA_CERT: &[u8] =
        include_bytes!("../../../../tests/fixtures/tls/reality-cert-mldsa65.der");
    const PLAIN_CERT: &[u8] =
        include_bytes!("../../../../tests/fixtures/tls/reality-cert-ed25519.der");
    const MLDSA_EXTENSION_OFFSET: usize = 126;
    const MLDSA_SIGNATURE_LEN: usize = 3309;
    const CERT_SIGNATURE_LEN: usize = 64;

    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        let length = u16::try_from(value.len())
            .expect("fixture length")
            .to_be_bytes();
        match value.len() {
            0..=127 => bytes.push(length[1]),
            128..=255 => bytes.extend_from_slice(&[0x81, length[1]]),
            _ => bytes.extend_from_slice(&[0x82, length[0], length[1]]),
        }
        bytes.extend_from_slice(value);
        bytes
    }

    pub(in crate::tls) fn mldsa65_leaf(key: &[u8], parameters: &[u8]) -> Vec<u8> {
        let mut algorithm = der(0x06, OID_ML_DSA_65);
        algorithm.extend_from_slice(parameters);
        let algorithm = der(0x30, &algorithm);
        let mut bits = vec![0];
        bits.extend_from_slice(key);
        let spki = der(0x30, &[algorithm.clone(), der(0x03, &bits)].concat());
        let empty_sequence = der(0x30, &[]);
        let mut tbs = der(0x02, &[1]);
        tbs.extend_from_slice(&algorithm);
        for _ in 0..3 {
            tbs.extend_from_slice(&empty_sequence);
        }
        tbs.extend_from_slice(&spki);
        der(
            0x30,
            &[der(0x30, &tbs), algorithm, der(0x03, &[0, 0])].concat(),
        )
    }

    #[test]
    fn mldsa65_certificate_verify_requires_matching_public_key_scheme_and_transcript() {
        let signing_key = MlDsa65SigningKey::from_seed(&[34; 32]);
        let public_key = signing_key.verifying_key().encode();
        let certificate =
            parse_certificate(&mldsa65_leaf(&public_key, &[])).expect("valid ML-DSA-65 SPKI");
        assert!(parse_certificate(&mldsa65_leaf(&public_key, &[0x05, 0])).is_err());
        assert!(parse_certificate(&mldsa65_leaf(&public_key[..32], &[])).is_err());
        let hash = [12; 32];
        let content = certificate_verify_content(&hash);
        let signature = sign_mldsa65_server_certificate_verify(&signing_key, &hash)
            .expect("ML-DSA-65 signature");
        assert!(
            verify_certificate_verify(&certificate, SIG_ML_DSA_65, &signature, &content).is_ok()
        );
        assert!(
            verify_certificate_verify(&certificate, SIG_ML_DSA_65, &signature[..32], &content)
                .is_err()
        );
        assert!(
            verify_certificate_verify(&certificate, SIG_ED25519, &signature, &content).is_err()
        );
        assert!(
            verify_certificate_verify(
                &certificate,
                SIG_ML_DSA_65,
                &signature,
                &certificate_verify_content(&[13; 32]),
            )
            .is_err()
        );
        let wrong_key = MlDsa65SigningKey::from_seed(&[56; 32])
            .verifying_key()
            .encode();
        let wrong_certificate =
            parse_certificate(&mldsa65_leaf(&wrong_key, &[])).expect("other certificate");
        assert!(
            verify_certificate_verify(&wrong_certificate, SIG_ML_DSA_65, &signature, &content)
                .is_err()
        );
        let mut tampered = signature;
        tampered[0] ^= 0x80;
        assert!(
            verify_certificate_verify(&certificate, SIG_ML_DSA_65, &tampered, &content).is_err()
        );
    }

    fn patch_plain_cert(auth_key: &[u8; 32]) -> Vec<u8> {
        let parsed = parse_certificate(PLAIN_CERT).expect("plain cert parses");
        let CertificatePublicKey::Ed25519(public_key) = parsed.public_key else {
            panic!("fixture is not Ed25519");
        };
        let signature = certificate_hmac(auth_key, &public_key).expect("cert hmac");
        let mut cert = PLAIN_CERT.to_vec();
        let end = cert.len();
        cert[end - CERT_SIGNATURE_LEN..].copy_from_slice(&signature);
        cert
    }

    fn signed_mldsa_fixture(auth_key: &[u8; 32]) -> (Vec<u8>, String) {
        let parsed = parse_certificate(MLDSA_CERT).expect("mldsa cert parses");
        let CertificatePublicKey::Ed25519(public_key) = parsed.public_key else {
            panic!("fixture is not Ed25519");
        };
        let signature = certificate_hmac(auth_key, &public_key).expect("cert hmac");
        let signing_key = MlDsa65SigningKey::from_seed(&[0x37_u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let pqv_text = encode_pqv(verifying_key.encode().as_slice()).expect("pqv");
        let transcript = certificate_hmac_transcript(
            auth_key,
            &public_key,
            b"client hello raw",
            b"server hello raw",
        )
        .expect("transcript");
        let ml_signature = signing_key.sign(&transcript).expect("signs transcript");
        assert_eq!(ml_signature.len(), MLDSA_SIGNATURE_LEN);
        let mut cert = MLDSA_CERT.to_vec();
        let end = cert.len();
        cert[end - CERT_SIGNATURE_LEN..].copy_from_slice(&signature);
        cert[MLDSA_EXTENSION_OFFSET..MLDSA_EXTENSION_OFFSET + MLDSA_SIGNATURE_LEN]
            .copy_from_slice(ml_signature.as_slice());
        (cert, pqv_text)
    }

    #[test]
    fn reality_verifier_accepts_hmac_and_mldsa_certificate_and_refuses_tampering() {
        let auth_key = [0x55_u8; 32];
        let (cert, pqv_text) = signed_mldsa_fixture(&auth_key);
        let pqv = decode_pqv(&pqv_text).expect("pqv decodes");
        let parsed = parse_certificate(&cert).expect("patched cert parses");
        assert_eq!(
            parsed.extension_signature.as_ref().map(Vec::len),
            Some(MLDSA_SIGNATURE_LEN)
        );
        let transcript = VerificationTranscript {
            client_hello: b"client hello raw",
            server_hello: b"server hello raw",
            server_name: "dl.google.com",
        };
        let verifier = RealityVerifier {
            auth_key,
            pqv: Some(pqv.clone()),
        };
        verifier.verify(&cert, &transcript).expect("verifies");
        let bad_client = VerificationTranscript {
            client_hello: b"other client hello",
            ..transcript
        };
        assert!(verifier.verify(&cert, &bad_client).is_err());
        let bad_server = VerificationTranscript {
            server_hello: b"other server hello",
            ..transcript
        };
        assert!(verifier.verify(&cert, &bad_server).is_err());
        let wrong_key_verifier = RealityVerifier {
            auth_key: [0x56_u8; 32],
            pqv: Some(pqv),
        };
        assert!(wrong_key_verifier.verify(&cert, &transcript).is_err());
        // With pqv configured the extension is required.
        let mut missing_extension = patch_plain_cert(&auth_key);
        let plain = parse_certificate(&missing_extension).expect("plain parses");
        assert!(plain.extension_signature.is_none());
        assert_eq!(
            verifier
                .verify(&missing_extension, &transcript)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default(),
            "REALITY error: REALITY certificate is missing the ML-DSA-65 extension signature"
        );
        // Without pqv the classic HMAC path works and ignores extensions.
        let classic = RealityVerifier {
            auth_key,
            pqv: None,
        };
        classic
            .verify(&missing_extension, &transcript)
            .expect("classic");
        // A bad Ed25519 HMAC is refused even without pqv.
        let end = missing_extension.len();
        missing_extension[end - 1] ^= 0x01;
        assert!(classic.verify(&missing_extension, &transcript).is_err());
    }

    fn server_hello_fixture() -> (Vec<u8>, [u8; 32]) {
        let session_id = [0x2a_u8; 32];
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x11_u8; 32]);
        body.push(32);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        let mut extensions = Vec::new();
        // supported_versions = TLS 1.3
        extensions.extend_from_slice(&0x002b_u16.to_be_bytes());
        extensions.extend_from_slice(&2_u16.to_be_bytes());
        extensions.extend_from_slice(&VERSION_TLS13.to_be_bytes());
        // key_share: GREASE-free X25519MLKEM768 key share of the right shape.
        extensions.extend_from_slice(&0x0033_u16.to_be_bytes());
        extensions.extend_from_slice(&((4 + 1120) as u16).to_be_bytes());
        extensions.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        extensions.extend_from_slice(&1120_u16.to_be_bytes());
        extensions.extend_from_slice(&[0x77_u8; 1120]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut raw = vec![HS_SERVER_HELLO];
        raw.push(((body.len() >> 16) & 0xff) as u8);
        raw.push(((body.len() >> 8) & 0xff) as u8);
        raw.push((body.len() & 0xff) as u8);
        raw.extend_from_slice(&body);
        (raw, session_id)
    }

    #[test]
    fn server_hello_parser_accepts_valid_and_refuses_bad_shapes() {
        let (raw, session_id) = server_hello_fixture();
        let parsed = parse_server_hello(&raw, &raw[4..], &session_id).expect("valid hello");
        assert_eq!(parsed.cipher, CipherSuite::Aes128GcmSha256);
        assert_eq!(parsed.key_share_group, GROUP_X25519_MLKEM768);
        assert_eq!(parsed.key_share.len(), 1120);

        assert!(parse_server_hello(&raw, &raw[4..], &[0x2b; 32]).is_err());
        let mut wrong_version = raw.clone();
        // Flip the supported_versions value from 0x0304 to 0x0303.
        let position = wrong_version
            .windows(2)
            .position(|window| window == VERSION_TLS13.to_be_bytes())
            .expect("version");
        wrong_version[position + 1] = 0x03;
        assert!(parse_server_hello(&wrong_version, &wrong_version[4..], &session_id).is_err());
        let mut hrr = raw.clone();
        hrr[6..38].copy_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        assert!(matches!(
            parse_server_hello(&hrr, &hrr[4..], &session_id),
            Err(TlsError::Unsupported(_))
        ));
        let mut bad_cipher = raw.clone();
        let cipher_position = 4 + 2 + 32 + 1 + 32;
        bad_cipher[cipher_position + 1] = 0x99;
        assert!(matches!(
            parse_server_hello(&bad_cipher, &bad_cipher[4..], &session_id),
            Err(TlsError::Unsupported(_))
        ));
        assert!(parse_server_hello(&raw[..10], &raw[4..10], &session_id).is_err());
    }

    #[test]
    fn certificate_and_certificate_verify_messages_parse_strictly() {
        // Certificate message with a zero context, one entry, no extensions.
        let mut body = vec![0_u8];
        let cert = b"certificate-bytes";
        let list_len = 3 + cert.len() + 2;
        body.extend_from_slice(&[
            ((list_len >> 16) & 0xff) as u8,
            ((list_len >> 8) & 0xff) as u8,
            (list_len & 0xff) as u8,
        ]);
        body.extend_from_slice(&[
            ((cert.len() >> 16) & 0xff) as u8,
            ((cert.len() >> 8) & 0xff) as u8,
            (cert.len() & 0xff) as u8,
        ]);
        body.extend_from_slice(cert);
        body.extend_from_slice(&[0, 0]);
        let parsed = parse_certificate_message(&body).expect("certificate message");
        assert_eq!(parsed, vec![cert.to_vec()]);
        assert!(parse_certificate_message(&body[..body.len() - 1]).is_err());
        let empty = [0_u8, 0, 0, 0];
        assert!(parse_certificate_message(&empty).is_err());

        let mut verify = Vec::new();
        verify.extend_from_slice(&SIG_ED25519.to_be_bytes());
        verify.extend_from_slice(&3_u16.to_be_bytes());
        verify.extend_from_slice(&[1, 2, 3]);
        let (scheme, signature) = parse_certificate_verify(&verify).expect("cv");
        assert_eq!(scheme, SIG_ED25519);
        assert_eq!(signature, &[1, 2, 3]);
        assert!(parse_certificate_verify(&[0, 0, 0, 5, 1]).is_err());
        assert!(parse_certificate_verify(&verify[..5]).is_err());
    }
}
