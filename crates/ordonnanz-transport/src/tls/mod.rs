//! TLS 1.3 client and server transport with a custom ClientHello (T-01, T-09, T-10).
//!
//! Why this exists instead of `rustls`: see ADR-0012. REALITY requires control over the
//! ClientHello session ID at offset 39 and modern REALITY servers require the hybrid
//! `X25519MLKEM768` key share before the optional `X25519` share. This module builds the
//! ClientHello and, in [`handshake`], runs the RFC 8446 client handshake with a pluggable
//! certificate verifier so REALITY can check the HMAC-SHA512 certificate signature and the
//! optional ML-DSA-65 `pqv` extension.
//! The server accepts certificate-authenticated TLS 1.3 through [`server`].
//!
//! Invariants: secrets are never formatted or logged; the generic certificate path must fail
//! closed; `hello` never leaks key material through `Debug`; every handshake record is
//! length-bounded before allocation.

pub mod handshake;
pub mod hello;
mod keys;
mod reality_server;
pub mod server;
mod stream;

pub use handshake::{
    CertificateVerifier, PinnedCertificateVerifier, RealitySettings, TlsClientConfig,
    TlsKeyExchange, TlsSessionInfo, VerificationTranscript, connect,
    sign_mldsa65_server_certificate_verify,
};
pub use hello::{ClientHelloConfig, ClientHelloMaterial, FingerprintProfile, RealityHello};
pub use reality_server::{RealityAccept, RealityServerConfig, accept_reality};
pub use server::{
    TlsServerConfig, TlsServerSessionInfo, TlsServerSigningKey, TlsServerStream, accept,
};
pub use stream::TlsClientStream;

use ordonnanz_protocols::reality::RealityError;

/// Why a TLS ClientHello or handshake was refused.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// The configured fingerprint name is not one of chrome, firefox or safari.
    #[error("unsupported TLS fingerprint `{0}`")]
    UnsupportedFingerprint(String),
    /// The server name is empty, non-ASCII or contains control characters.
    #[error("invalid TLS server name")]
    InvalidServerName,
    /// ALPN protocols are empty, too long or not ASCII.
    #[error("invalid TLS ALPN list")]
    InvalidAlpn,
    /// Randomness could not be obtained from the operating system.
    #[error("TLS random source failed: {0}")]
    Random(String),
    /// REALITY session-id sealing or certificate verification refused the handshake.
    #[error("REALITY error: {0}")]
    Reality(#[from] RealityError),
    /// The ClientHello exceeds the 24-bit handshake length limit.
    #[error("TLS ClientHello is too large")]
    HelloTooLarge,
    /// A message did not have the expected handshake type or length.
    #[error("malformed TLS handshake: {0}")]
    Malformed(String),
    /// A record violated TLS framing rules.
    #[error("TLS record error: {0}")]
    Record(String),
    /// The server sent a TLS alert.
    #[error("TLS alert (level {level}, description {description})")]
    Alert {
        /// Alert level byte (1 warning, 2 fatal).
        level: u8,
        /// Alert description byte.
        description: u8,
    },
    /// The server selected a cipher suite or group this client does not implement.
    #[error("unsupported TLS parameter: {0}")]
    Unsupported(String),
    /// The peer selected classical key exchange under a strict policy.
    #[error("the peer did not select hybrid post-quantum key exchange required by this profile")]
    HybridKeyExchangeRequired,
    /// The server certificate or CertificateVerify signature was rejected.
    #[error("TLS certificate verification failed: {0}")]
    Certificate(String),
    /// The peer certificate uses a public key algorithm the verifier does not handle.
    #[error("TLS certificate verification failed: unsupported server certificate key algorithm")]
    UnsupportedCertificateKey,
    /// The server Finished message did not verify.
    #[error("TLS Finished verification failed")]
    FinishedMismatch,
    /// A key schedule or AEAD operation failed.
    #[error("TLS cryptography error: {0}")]
    Crypto(String),
    /// The peer closed the connection.
    #[error("TLS peer closed the connection")]
    Closed,
    /// Underlying socket error.
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Check a server name for TLS SNI: non-empty ASCII, at most 253 characters, no NUL or
/// whitespace, and not an IP literal.
///
/// # Errors
///
/// Returns [`TlsError::InvalidServerName`] for any invalid name.
pub fn validate_server_name(name: &str) -> Result<(), TlsError> {
    if name.is_empty()
        || name.len() > 253
        || !name.is_ascii()
        || name
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'/')
        || name.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(TlsError::InvalidServerName);
    }
    Ok(())
}
