//! TLS 1.3 ClientHello construction for browser fingerprint profiles and REALITY (T-09/T-10).
//!
//! The builder emits the handshake message (type 1 + 24-bit length + body). Profiles mirror the
//! uTLS shapes Xray uses: Chrome (`HelloChrome_Auto`/155), Firefox (`HelloFirefox_148`) and
//! Safari (`HelloSafari_26_3`). Every profile carries the hybrid `X25519MLKEM768` key share
//! before the optional `X25519` share, which REALITY servers since v26.9.9 require; the
//! Marketplace-style GREASE and optional extension bodies are kept faithful where they affect
//! shape. Chrome shuffles its extension order per connection, as uTLS does.
//!
//! REALITY authentication: the client generates the key share secret keys first, then builds
//! the ClientHello with a zeroed session ID, derives the auth key from X25519(standalone key
//! share private key, REALITY public key) and `Hello.random[..20]` under info `"REALITY"`, and
//! seals the 16-byte auth plaintext into session id bytes 39..71. The standalone X25519 key
//! share is the one REALITY's server uses when present (matching Xray's `Ecdhe` selection);
//! hybrid's X25519 component is used only if a profile had no standalone share.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ordonnanz_core::crypto::pq::{ML_KEM_768_CIPHERTEXT_LEN, MlKem768Key};
use ordonnanz_protocols::reality::{
    self, CLIENT_VERSION, reality_auth_key, seal_client_hello, x25519_public_key,
    x25519_shared_secret,
};
use zeroize::Zeroize;

use super::TlsError;

/// TLS 1.3 cipher suite: `TLS_AES_128_GCM_SHA256`.
pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
/// TLS 1.3 cipher suite: `TLS_AES_256_GCM_SHA384`.
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
/// TLS 1.3 cipher suite: `TLS_CHACHA20_POLY1305_SHA256`.
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// TLS 1.3 supported_versions value.
pub const VERSION_TLS13: u16 = 0x0304;
/// Legacy TLS 1.2 version value.
pub const VERSION_TLS12: u16 = 0x0303;
/// Supported group: X25519.
pub const GROUP_X25519: u16 = 0x001d;
/// Supported group: secp256r1.
pub const GROUP_SECP256R1: u16 = 0x0017;
/// Supported group: secp384r1.
pub const GROUP_SECP384R1: u16 = 0x0018;
/// Supported group: secp521r1.
pub const GROUP_SECP521R1: u16 = 0x0019;
/// Supported group: hybrid X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, 4588).
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

/// TLS SignatureScheme assigned to pure ML-DSA-65.
pub const SIG_ML_DSA_65: u16 = 0x0905;

const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Browser fingerprint profile used to shape the ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintProfile {
    /// Chrome (uTLS `HelloChrome_Auto`, chrome-155 shape).
    Chrome,
    /// Firefox (uTLS `HelloFirefox_Auto`, firefox-148 shape).
    Firefox,
    /// Safari (uTLS `HelloSafari_Auto`, safari-26.3 shape).
    Safari,
}

impl FingerprintProfile {
    /// Parse a fingerprint name as used by share links (`fp=...`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::UnsupportedFingerprint`] for an unknown or empty name.
    pub fn parse(name: &str) -> Result<Self, TlsError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
            "safari" => Ok(Self::Safari),
            other => Err(TlsError::UnsupportedFingerprint(other.to_string())),
        }
    }

    /// The share-link name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
        }
    }
}

/// REALITY parameters needed while building the ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityHello {
    /// The 32-byte REALITY X25519 public key (`pbk`).
    pub public_key: [u8; 32],
    /// The 8-byte short id (`sid`), zero-padded on the right.
    pub short_id: [u8; 8],
}

/// How to build a ClientHello.
#[derive(Debug, Clone)]
pub struct ClientHelloConfig {
    /// SNI server name.
    pub server_name: String,
    /// Browser profile shaping cipher suites and extensions.
    pub fingerprint: FingerprintProfile,
    /// ALPN protocols offered, in preference order.
    pub alpn: Vec<String>,
    /// REALITY authentication parameters, when running REALITY.
    pub reality: Option<RealityHello>,
}

impl ClientHelloConfig {
    /// Configuration with the profile's default ALPN (`h2`, `http/1.1`).
    ///
    /// # Errors
    ///
    /// Validates the server name and ALPN up front.
    pub fn new(
        server_name: impl Into<String>,
        fingerprint: FingerprintProfile,
    ) -> Result<Self, TlsError> {
        let config = Self {
            server_name: server_name.into(),
            fingerprint,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            reality: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Replace the ALPN offer.
    ///
    /// # Errors
    ///
    /// Validates the resulting configuration.
    pub fn with_alpn(
        mut self,
        alpn: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, TlsError> {
        self.alpn = alpn.into_iter().map(Into::into).collect();
        self.validate()?;
        Ok(self)
    }

    /// Attach REALITY parameters.
    #[must_use]
    pub fn with_reality(mut self, reality: RealityHello) -> Self {
        self.reality = Some(reality);
        self
    }

    /// Validate the server name and ALPN list.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::InvalidServerName`] or [`TlsError::InvalidAlpn`].
    pub fn validate(&self) -> Result<(), TlsError> {
        super::validate_server_name(&self.server_name)?;
        if self.alpn.is_empty() {
            return Err(TlsError::InvalidAlpn);
        }
        let mut total = 0_usize;
        for protocol in &self.alpn {
            if protocol.is_empty() || protocol.len() > 255 || !is_visible_ascii(protocol) {
                return Err(TlsError::InvalidAlpn);
            }
            total += 1 + protocol.len();
        }
        if total > 65_535 {
            return Err(TlsError::InvalidAlpn);
        }
        Ok(())
    }
}

/// Deterministic inputs for the ClientHello, used by tests and conformance fixtures.
#[derive(Clone)]
pub struct ClientHelloMaterial {
    /// 32-byte ClientHello random.
    pub random: [u8; 32],
    /// Random session id used when REALITY is not configured (REALITY overwrites it).
    pub session_id: [u8; 32],
    /// One of the sixteen GREASE values.
    pub grease: u16,
    /// Legacy session id Unix timestamp for REALITY.
    pub unix_time: u32,
    /// 64-byte ML-KEM-768 decapsulation seed.
    pub mlkem_seed: [u8; 64],
    /// X25519 private key used in the hybrid key share.
    pub hybrid_x25519_private: [u8; 32],
    /// X25519 private key used in the standalone key share.
    pub standalone_x25519_private: [u8; 32],
    /// Entropy for Chrome's extension shuffle.
    pub shuffle_seed: [u8; 32],
}

impl fmt::Debug for ClientHelloMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientHelloMaterial(<redacted>)")
    }
}

impl Drop for ClientHelloMaterial {
    fn drop(&mut self) {
        self.mlkem_seed.zeroize();
        self.hybrid_x25519_private.zeroize();
        self.standalone_x25519_private.zeroize();
    }
}

impl ClientHelloMaterial {
    /// Generate fresh randomness from the operating system.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Random`] when the OS random source fails.
    pub fn fresh() -> Result<Self, TlsError> {
        let mut random = [0_u8; 32];
        let mut session_id = [0_u8; 32];
        let mut mlkem_seed = [0_u8; 64];
        let mut hybrid = [0_u8; 32];
        let mut standalone = [0_u8; 32];
        let mut shuffle_seed = [0_u8; 32];
        let mut extra = [0_u8; 5];
        for buffer in [
            &mut random[..],
            &mut session_id[..],
            &mut mlkem_seed[..],
            &mut hybrid[..],
            &mut standalone[..],
            &mut shuffle_seed[..],
            &mut extra[..],
        ] {
            getrandom::fill(buffer).map_err(|error| TlsError::Random(error.to_string()))?;
        }
        let grease = GREASE_VALUES[usize::from(extra[0] & 0x0f)];
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| TlsError::Random(error.to_string()))?
            .as_secs();
        let unix_time = u32::try_from(seconds).unwrap_or(u32::MAX);
        Ok(Self {
            random,
            session_id,
            grease,
            unix_time,
            mlkem_seed,
            hybrid_x25519_private: hybrid,
            standalone_x25519_private: standalone,
            shuffle_seed,
        })
    }
}

/// Secret key shares kept after building the ClientHello.
pub(crate) struct ClientHelloKeys {
    pub(crate) mlkem_decapsulation: MlKem768Key,
    pub(crate) hybrid_x25519_private: [u8; 32],
    pub(crate) standalone_x25519_private: [u8; 32],
}

impl fmt::Debug for ClientHelloKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientHelloKeys(<redacted>)")
    }
}

/// A built, REALITY-sealed (when configured) ClientHello handshake message.
pub struct BuiltClientHello {
    message: Vec<u8>,
    random: [u8; 32],
    session_id: [u8; 32],
    grease: u16,
    wings: ClientHelloKeys,
    reality_auth_key: Option<[u8; 32]>,
}

impl fmt::Debug for BuiltClientHello {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BuiltClientHello")
            .field("len", &self.message.len())
            .field("grease", &format_args!("{:#06x}", self.grease))
            .field("reality", &self.reality_auth_key.is_some())
            .finish_non_exhaustive()
    }
}

impl BuiltClientHello {
    /// The raw handshake message (starts with type 1 and a 24-bit length).
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// The 32-byte ClientHello random.
    pub const fn random(&self) -> &[u8; 32] {
        &self.random
    }

    /// The 32-byte session id written into the message (sealed for REALITY).
    pub const fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    /// The GREASE value used consistently across the hello.
    pub const fn grease(&self) -> u16 {
        self.grease
    }

    /// The REALITY auth key derived from the hello's X25519 key share, when configured.
    pub const fn reality_auth_key(&self) -> Option<&[u8; 32]> {
        self.reality_auth_key.as_ref()
    }

    /// Derive the TLS shared secret from the server's hybrid key share.
    pub(crate) fn hybrid_shared_secret(&self, server_share: &[u8]) -> Result<[u8; 64], TlsError> {
        if server_share.len() != ML_KEM_768_CIPHERTEXT_LEN + 32 {
            return Err(TlsError::Record(format!(
                "X25519MLKEM768 server share is {} bytes, expected {}",
                server_share.len(),
                ML_KEM_768_CIPHERTEXT_LEN + 32
            )));
        }
        let (ciphertext, server_public) = server_share.split_at(ML_KEM_768_CIPHERTEXT_LEN);
        let mlkem_secret = self
            .wings
            .mlkem_decapsulation
            .decapsulate(ciphertext)
            .map_err(|_| TlsError::Record("bad ML-KEM-768 ciphertext".to_string()))?;
        let mut server_x25519 = [0_u8; 32];
        server_x25519.copy_from_slice(server_public);
        let ecdhe_secret = x25519_shared_secret(&self.wings.hybrid_x25519_private, &server_x25519)?;
        let mut combined = [0_u8; 64];
        combined[..32].copy_from_slice(mlkem_secret.expose());
        combined[32..].copy_from_slice(&ecdhe_secret);
        Ok(combined)
    }

    /// Derive the TLS shared secret from a classical X25519 server key share.
    pub(crate) fn x25519_shared_secret(&self, server_share: &[u8]) -> Result<[u8; 32], TlsError> {
        let server_public: [u8; 32] = server_share
            .try_into()
            .map_err(|_| TlsError::Record("X25519 server share is not 32 bytes".to_string()))?;
        Ok(x25519_shared_secret(
            &self.wings.standalone_x25519_private,
            &server_public,
        )?)
    }
}

#[derive(Debug, Clone)]
enum Extension {
    Grease(u16, Vec<u8>),
    Sni(String),
    ExtendedMasterSecret,
    RenegotiationInfo,
    SupportedGroups(Vec<u16>),
    SupportedPoints,
    SessionTicket,
    Alpn(Vec<String>),
    StatusRequest,
    SignatureAlgorithms(Vec<u16>),
    Sct,
    KeyShare(Vec<KeyShare>),
    PskModes(Vec<u8>),
    SupportedVersions(Vec<u16>),
    CompressCertificate(Vec<u8>),
    ApplicationSettings(Vec<String>),
    DelegatedCredentials(Vec<u16>),
    RecordSizeLimit(u16),
}

#[derive(Debug, Clone)]
struct KeyShare {
    group: u16,
    data: Vec<u8>,
}

/// Build a TLS 1.3 ClientHello for the configured profile and REALITY parameters.
///
/// # Errors
///
/// Returns [`TlsError`] on invalid configuration, randomness failure, malformed key material
/// or a ClientHello that exceeds the handshake size limit.
pub fn build_client_hello(
    config: &ClientHelloConfig,
    material: Option<ClientHelloMaterial>,
) -> Result<BuiltClientHello, TlsError> {
    build_client_hello_for_authentication(config, material, false)
}

pub(super) fn build_client_hello_for_authentication(
    config: &ClientHelloConfig,
    material: Option<ClientHelloMaterial>,
    offer_mldsa65: bool,
) -> Result<BuiltClientHello, TlsError> {
    config.validate()?;
    let material = match material {
        Some(material) => material,
        None => ClientHelloMaterial::fresh()?,
    };
    if !GREASE_VALUES.contains(&material.grease) {
        return Err(TlsError::Unsupported(format!(
            "GREASE value {:#06x}",
            material.grease
        )));
    }

    // Key shares: ML-KEM-768 + X25519 for the hybrid share, plus a standalone X25519 share.
    let decapsulation = MlKem768Key::from_seed(&material.mlkem_seed);
    let mlkem_public = decapsulation.public_key();
    let hybrid_x25519_public = x25519_public_key(&material.hybrid_x25519_private);
    let standalone_x25519_public = x25519_public_key(&material.standalone_x25519_private);
    let mut hybrid_share = Vec::with_capacity(mlkem_public.len() + 32);
    hybrid_share.extend_from_slice(mlkem_public.as_ref());
    hybrid_share.extend_from_slice(&hybrid_x25519_public);

    let mut extensions = profile_extensions(
        config.fingerprint,
        &config.server_name,
        &config.alpn,
        material.grease,
        hybrid_share,
        standalone_x25519_public,
    )?;
    if offer_mldsa65 {
        for extension in &mut extensions {
            if let Extension::SignatureAlgorithms(schemes) = extension {
                for scheme in [super::handshake::SIG_ED25519, SIG_ML_DSA_65] {
                    if !schemes.contains(&scheme) {
                        schemes.push(scheme);
                    }
                }
                break;
            }
        }
    }
    match config.fingerprint {
        FingerprintProfile::Chrome => {
            shuffle_chrome_extensions(&mut extensions, &material.shuffle_seed)
        }
        FingerprintProfile::Firefox | FingerprintProfile::Safari => {}
    }

    let mut body = Vec::new();
    body.extend_from_slice(&VERSION_TLS12.to_be_bytes());
    body.extend_from_slice(&material.random);
    body.push(32);
    body.extend_from_slice(&material.session_id);
    let ciphers = profile_cipher_suites(config.fingerprint, material.grease);
    push_u16_len(&mut body, ciphers.len() * 2)?;
    for cipher in ciphers {
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // one compression method: null
    let encoded_extensions = encode_extensions(&extensions)?;
    push_u16_len(&mut body, encoded_extensions.len())?;
    body.extend_from_slice(&encoded_extensions);

    let body_len = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= 0x00ff_ffff)
        .ok_or(TlsError::HelloTooLarge)?;
    let mut message = Vec::with_capacity(4 + body.len());
    message.push(0x01);
    message.push(((body_len >> 16) & 0xff) as u8);
    message.push(((body_len >> 8) & 0xff) as u8);
    message.push((body_len & 0xff) as u8);
    message.extend_from_slice(&body);

    let mut auth_key = None;
    if let Some(reality) = &config.reality {
        // REALITY uses the standalone X25519 key share when present; the hybrid share's X25519
        // component is only a fallback for profiles without a standalone share.
        let shared =
            x25519_shared_secret(&material.standalone_x25519_private, &reality.public_key)?;
        auth_key = Some(reality_auth_key(&shared, &material.random)?);
        seal_client_hello(
            &mut message,
            &material.random,
            &shared,
            &reality.short_id,
            material.unix_time,
            CLIENT_VERSION,
        )?;
    }
    let mut session_id = [0_u8; 32];
    session_id.copy_from_slice(&message[reality::SESSION_ID_OFFSET..reality::MIN_HELLO_LEN]);

    Ok(BuiltClientHello {
        message,
        random: material.random,
        session_id,
        grease: material.grease,
        wings: ClientHelloKeys {
            mlkem_decapsulation: decapsulation,
            hybrid_x25519_private: material.hybrid_x25519_private,
            standalone_x25519_private: material.standalone_x25519_private,
        },
        reality_auth_key: auth_key,
    })
}

fn profile_cipher_suites(profile: FingerprintProfile, grease: u16) -> Vec<u16> {
    match profile {
        FingerprintProfile::Chrome => vec![
            grease,
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        FingerprintProfile::Firefox => vec![
            TLS_AES_128_GCM_SHA256,
            TLS_CHACHA20_POLY1305_SHA256,
            TLS_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xcca9,
            0xcca8,
            0xc02c,
            0xc030,
            0xc00a,
            0xc009,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        FingerprintProfile::Safari => vec![
            grease,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            TLS_AES_128_GCM_SHA256,
            0xc02c,
            0xc02b,
            0xcca9,
            0xc030,
            0xc02f,
            0xcca8,
            0xc00a,
            0xc009,
            0xc014,
            0xc013,
            0x009d,
            0x009c,
            0x0035,
            0x002f,
            0xc00a,
            0x0013,
            0x000a,
        ],
    }
}

fn profile_extensions(
    profile: FingerprintProfile,
    server_name: &str,
    alpn: &[String],
    grease: u16,
    hybrid_share: Vec<u8>,
    standalone_public: [u8; 32],
) -> Result<Vec<Extension>, TlsError> {
    let mut key_shares = Vec::new();
    match profile {
        FingerprintProfile::Chrome => {
            key_shares.push(KeyShare {
                group: grease,
                data: vec![0],
            });
        }
        FingerprintProfile::Safari => {
            key_shares.push(KeyShare {
                group: grease,
                data: vec![0],
            });
        }
        FingerprintProfile::Firefox => {}
    }
    key_shares.push(KeyShare {
        group: GROUP_X25519_MLKEM768,
        data: hybrid_share,
    });
    key_shares.push(KeyShare {
        group: GROUP_X25519,
        data: standalone_public.to_vec(),
    });

    let extensions = match profile {
        FingerprintProfile::Chrome => vec![
            Extension::Grease(grease, Vec::new()),
            Extension::Sni(server_name.to_string()),
            Extension::ExtendedMasterSecret,
            Extension::RenegotiationInfo,
            Extension::SupportedGroups(vec![
                grease,
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
            ]),
            Extension::SupportedPoints,
            Extension::SessionTicket,
            Extension::Alpn(alpn.to_vec()),
            Extension::StatusRequest,
            Extension::SignatureAlgorithms(vec![
                grease, 0x0904, // ML-DSA-44
                0x0905, // ML-DSA-65
                0x0906, // ML-DSA-87
                0x0403, // ecdsa_secp256r1_sha256
                0x0804, // rsa_pss_rsae_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0805, // rsa_pss_rsae_sha384
                0x0501, // rsa_pkcs1_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0601, // rsa_pkcs1_sha512
            ]),
            Extension::Sct,
            Extension::KeyShare(key_shares),
            Extension::PskModes(vec![1]),
            Extension::SupportedVersions(vec![grease, VERSION_TLS13, VERSION_TLS12]),
            Extension::CompressCertificate(vec![2]), // brotli
            Extension::ApplicationSettings(vec!["h2".to_string()]),
            Extension::Grease(next_grease(grease), vec![0]),
        ],
        FingerprintProfile::Firefox => vec![
            Extension::Sni(server_name.to_string()),
            Extension::ExtendedMasterSecret,
            Extension::RenegotiationInfo,
            Extension::SupportedGroups(vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
                0x0100,
                0x0101,
            ]),
            Extension::SupportedPoints,
            Extension::Alpn(alpn.to_vec()),
            Extension::StatusRequest,
            Extension::DelegatedCredentials(vec![0x0403, 0x0503, 0x0603, 0x0203]),
            Extension::Sct,
            Extension::KeyShare(key_shares),
            Extension::SupportedVersions(vec![VERSION_TLS13, VERSION_TLS12]),
            Extension::SignatureAlgorithms(vec![
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                0x0201,
            ]),
            Extension::RecordSizeLimit(0x4001),
            Extension::CompressCertificate(vec![1, 2, 3]), // zlib, brotli, zstd
        ],
        FingerprintProfile::Safari => vec![
            Extension::Grease(grease, Vec::new()),
            Extension::Sni(server_name.to_string()),
            Extension::ExtendedMasterSecret,
            Extension::RenegotiationInfo,
            Extension::SupportedGroups(vec![
                grease,
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
            ]),
            Extension::SupportedPoints,
            Extension::Alpn(alpn.to_vec()),
            Extension::StatusRequest,
            Extension::SignatureAlgorithms(vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ]),
            Extension::Sct,
            Extension::KeyShare(key_shares),
            Extension::PskModes(vec![1]),
            Extension::SupportedVersions(vec![grease, VERSION_TLS13, VERSION_TLS12]),
            Extension::CompressCertificate(vec![1]), // zlib
            Extension::Grease(next_grease(grease), vec![0]),
        ],
    };
    Ok(extensions)
}

fn shuffle_chrome_extensions(extensions: &mut [Extension], seed: &[u8; 32]) {
    if extensions.len() <= 2 {
        return;
    }
    let mut state = u64::from_be_bytes([
        seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7],
    ]);
    let inner_end = extensions.len() - 1;
    let inner = &mut extensions[1..inner_end];
    for index in (1..inner.len()).rev() {
        // SplitMix64: deterministic and well-distributed for a testable shuffle.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^= value >> 31;
        let swap = (value % (index as u64 + 1)) as usize;
        inner.swap(index, swap);
    }
}

fn encode_extensions(extensions: &[Extension]) -> Result<Vec<u8>, TlsError> {
    let mut out = Vec::new();
    for extension in extensions {
        let (kind, body) = encode_extension(extension)?;
        out.extend_from_slice(&kind.to_be_bytes());
        let length = u16::try_from(body.len()).map_err(|_| TlsError::HelloTooLarge)?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&body);
    }
    Ok(out)
}

fn encode_extension(extension: &Extension) -> Result<(u16, Vec<u8>), TlsError> {
    let mut body = Vec::new();
    let kind = match extension {
        Extension::Grease(kind, body_extra) => {
            return Ok((*kind, body_extra.clone()));
        }
        Extension::Sni(name) => {
            let name_length = u16::try_from(name.len()).map_err(|_| TlsError::InvalidServerName)?;
            push_u16_len(&mut body, 3 + name.len())?;
            body.push(0);
            body.extend_from_slice(&name_length.to_be_bytes());
            body.extend_from_slice(name.as_bytes());
            0x0000
        }
        Extension::ExtendedMasterSecret => 0x0017,
        Extension::RenegotiationInfo => {
            body.push(0);
            0xff01
        }
        Extension::SupportedGroups(groups) => {
            push_u16_len(&mut body, groups.len() * 2)?;
            for group in groups {
                body.extend_from_slice(&group.to_be_bytes());
            }
            0x000a
        }
        Extension::SupportedPoints => {
            body.extend_from_slice(&[1, 0]);
            0x000b
        }
        Extension::SessionTicket => 0x0023,
        Extension::Alpn(protocols) => {
            let mut list = Vec::new();
            for protocol in protocols {
                if protocol.is_empty() || protocol.len() > 255 || !is_visible_ascii(protocol) {
                    return Err(TlsError::InvalidAlpn);
                }
                list.push(protocol.len() as u8);
                list.extend_from_slice(protocol.as_bytes());
            }
            push_u16_len(&mut body, list.len())?;
            body.extend_from_slice(&list);
            0x0010
        }
        Extension::StatusRequest => {
            body.extend_from_slice(&[1, 0, 0, 0, 0]);
            0x0005
        }
        Extension::SignatureAlgorithms(schemes) => {
            push_u16_len(&mut body, schemes.len() * 2)?;
            for scheme in schemes {
                body.extend_from_slice(&scheme.to_be_bytes());
            }
            0x000d
        }
        Extension::Sct => 0x0012,
        Extension::KeyShare(shares) => {
            let mut list = Vec::new();
            for share in shares {
                list.extend_from_slice(&share.group.to_be_bytes());
                let length =
                    u16::try_from(share.data.len()).map_err(|_| TlsError::HelloTooLarge)?;
                list.extend_from_slice(&length.to_be_bytes());
                list.extend_from_slice(&share.data);
            }
            push_u16_len(&mut body, list.len())?;
            body.extend_from_slice(&list);
            0x0033
        }
        Extension::PskModes(modes) => {
            body.push(u8::try_from(modes.len()).map_err(|_| TlsError::HelloTooLarge)?);
            body.extend_from_slice(modes);
            0x002d
        }
        Extension::SupportedVersions(versions) => {
            body.push(u8::try_from(versions.len() * 2).map_err(|_| TlsError::HelloTooLarge)?);
            for version in versions {
                body.extend_from_slice(&version.to_be_bytes());
            }
            0x002b
        }
        Extension::CompressCertificate(algorithms) => {
            // RFC 8879 encodes the scheme list length in bytes, not in scheme count.
            let length = u16::try_from(algorithms.len())
                .ok()
                .and_then(|count| count.checked_mul(2))
                .and_then(|bytes| u8::try_from(bytes).ok())
                .ok_or(TlsError::HelloTooLarge)?;
            body.push(length);
            for algorithm in algorithms {
                body.extend_from_slice(&u16::from(*algorithm).to_be_bytes());
            }
            0x001b
        }
        Extension::ApplicationSettings(protocols) => {
            let mut list = Vec::new();
            for protocol in protocols {
                if protocol.is_empty() || protocol.len() > 255 || !is_visible_ascii(protocol) {
                    return Err(TlsError::InvalidAlpn);
                }
                list.push(protocol.len() as u8);
                list.extend_from_slice(protocol.as_bytes());
            }
            push_u16_len(&mut body, list.len())?;
            body.extend_from_slice(&list);
            0x44cd
        }
        Extension::DelegatedCredentials(schemes) => {
            push_u16_len(&mut body, schemes.len() * 2)?;
            for scheme in schemes {
                body.extend_from_slice(&scheme.to_be_bytes());
            }
            0x0022
        }
        Extension::RecordSizeLimit(limit) => {
            body.extend_from_slice(&limit.to_be_bytes());
            0x001c
        }
    };
    Ok((kind, body))
}

fn next_grease(grease: u16) -> u16 {
    let index = GREASE_VALUES
        .iter()
        .position(|value| *value == grease)
        .unwrap_or(0);
    GREASE_VALUES[(index + 1) % GREASE_VALUES.len()]
}

fn is_visible_ascii(value: &str) -> bool {
    value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn push_u16_len(out: &mut Vec<u8>, length: usize) -> Result<(), TlsError> {
    let length = u16::try_from(length).map_err(|_| TlsError::HelloTooLarge)?;
    out.extend_from_slice(&length.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::crypto::pq::{ML_KEM_768_PUBLIC_KEY_LEN, ml_kem_768_encapsulate};
    use ordonnanz_protocols::reality::{open_client_hello_session, parse_short_id};

    fn material(seed: u8) -> ClientHelloMaterial {
        ClientHelloMaterial {
            random: [seed; 32],
            session_id: [seed.wrapping_add(1); 32],
            grease: 0x4a4a,
            unix_time: 1_800_000_000,
            mlkem_seed: [seed.wrapping_add(2); 64],
            hybrid_x25519_private: [seed.wrapping_add(3); 32],
            standalone_x25519_private: [seed.wrapping_add(4); 32],
            shuffle_seed: [seed.wrapping_add(5); 32],
        }
    }

    struct ParsedHello {
        session_id: Vec<u8>,
        ciphers: Vec<u16>,
        extensions: Vec<(u16, Vec<u8>)>,
    }

    impl ParsedHello {
        fn parse(message: &[u8]) -> Self {
            assert_eq!(message[0], 1);
            let declared = usize::from(message[1]) << 16
                | usize::from(message[2]) << 8
                | usize::from(message[3]);
            assert_eq!(declared, message.len() - 4);
            let body = &message[4..];
            assert_eq!(&body[..2], &VERSION_TLS12.to_be_bytes());
            let mut offset = 2 + 32;
            let session_len = usize::from(body[offset]);
            offset += 1;
            let session_id = body[offset..offset + session_len].to_vec();
            offset += session_len;
            let cipher_bytes = usize::from(u16::from_be_bytes([body[offset], body[offset + 1]]));
            offset += 2;
            let mut ciphers = Vec::new();
            for chunk in body[offset..offset + cipher_bytes].chunks_exact(2) {
                ciphers.push(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            offset += cipher_bytes;
            let compression_len = usize::from(body[offset]);
            assert_eq!(body[offset + 1..offset + 1 + compression_len], [0]);
            offset += 1 + compression_len;
            let extensions_len = usize::from(u16::from_be_bytes([body[offset], body[offset + 1]]));
            offset += 2;
            let end = offset + extensions_len;
            let mut extensions = Vec::new();
            while offset < end {
                let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
                let length = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
                let data = body[offset + 4..offset + 4 + length].to_vec();
                offset += 4 + length;
                extensions.push((ext_type, data));
            }
            assert_eq!(offset, body.len());
            Self {
                session_id,
                ciphers,
                extensions,
            }
        }

        fn extension(&self, kind: u16) -> Option<&[u8]> {
            self.extensions
                .iter()
                .find(|(ext_type, _)| *ext_type == kind)
                .map(|(_, data)| data.as_slice())
        }

        fn key_shares(&self) -> Vec<(u16, Vec<u8>)> {
            let data = self.extension(0x0033).expect("key_share extension");
            let mut offset = 2;
            let end = 2 + usize::from(u16::from_be_bytes([data[0], data[1]]));
            let mut shares = Vec::new();
            while offset < end {
                let group = u16::from_be_bytes([data[offset], data[offset + 1]]);
                let length = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
                shares.push((group, data[offset + 4..offset + 4 + length].to_vec()));
                offset += 4 + length;
            }
            shares
        }

        fn supported_versions(&self) -> Vec<u16> {
            let data = self.extension(0x002b).expect("supported_versions");
            let count = usize::from(data[0]);
            data[1..1 + count]
                .chunks_exact(2)
                .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
                .collect()
        }
    }

    #[test]
    fn all_profiles_carry_hybrid_share_before_x25519_and_tls13() {
        for profile in [
            FingerprintProfile::Chrome,
            FingerprintProfile::Firefox,
            FingerprintProfile::Safari,
        ] {
            let config = ClientHelloConfig::new("example.com", profile).expect("config");
            let built = build_client_hello(&config, Some(material(7))).expect("hello");
            let parsed = ParsedHello::parse(built.message());
            assert_eq!(parsed.session_id, vec![8_u8; 32]);
            for suite in [
                TLS_AES_128_GCM_SHA256,
                TLS_AES_256_GCM_SHA384,
                TLS_CHACHA20_POLY1305_SHA256,
            ] {
                assert!(
                    parsed.ciphers.contains(&suite),
                    "{profile:?} lacks {suite:#x}"
                );
            }
            let versions = parsed.supported_versions();
            assert!(versions.contains(&VERSION_TLS13));
            let shares = parsed.key_shares();
            let hybrid = shares
                .iter()
                .position(|(group, _)| *group == GROUP_X25519_MLKEM768)
                .expect("hybrid share");
            let x25519 = shares
                .iter()
                .position(|(group, _)| *group == GROUP_X25519)
                .expect("x25519 share");
            assert!(hybrid < x25519, "{profile:?}: hybrid must precede X25519");
            assert_eq!(shares[hybrid].1.len(), 1184 + 32);
            assert_eq!(shares[x25519].1.len(), 32);
            if matches!(
                profile,
                FingerprintProfile::Chrome | FingerprintProfile::Safari
            ) {
                assert_eq!(shares[0].0, 0x4a4a);
                assert_eq!(shares[0].1, vec![0_u8]);
            } else {
                assert_eq!(shares[0].0, GROUP_X25519_MLKEM768);
            }
            let sni = parsed.extension(0x0000).expect("SNI");
            assert_eq!(
                sni,
                &[
                    0, 14, 0, 0, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
                    b'm'
                ]
            );
            let alpn = parsed.extension(0x0010).expect("ALPN");
            assert!(alpn.windows(2).any(|window| window == b"h2"));
            assert!(alpn.windows(8).any(|window| window == b"http/1.1"));
            let compress = parsed.extension(0x001b).expect("compress_certificate");
            assert_eq!(usize::from(compress[0]), compress.len() - 1);
            assert_eq!((compress.len() - 1) % 2, 0);
            let types: Vec<u16> = parsed.extensions.iter().map(|(kind, _)| *kind).collect();
            match profile {
                FingerprintProfile::Chrome => {
                    assert_eq!(types.first(), Some(&0x4a4a));
                    assert_eq!(types.last(), Some(&0x5a5a));
                }
                FingerprintProfile::Firefox => {
                    assert!(!types.contains(&0x4a4a));
                }
                FingerprintProfile::Safari => {
                    assert_eq!(types.first(), Some(&0x4a4a));
                    assert_eq!(types.last(), Some(&0x5a5a));
                }
            }
        }
    }

    #[test]
    fn reality_seals_session_id_and_server_opens_it() {
        let server_private = [9_u8; 32];
        let public_key = x25519_public_key(&server_private);
        let short_id = parse_short_id("c5e6c93c").expect("short id");
        let config = ClientHelloConfig::new("dl.google.com", FingerprintProfile::Chrome)
            .expect("config")
            .with_reality(RealityHello {
                public_key,
                short_id,
            });
        let input = material(11);
        let built = build_client_hello(&config, Some(input.clone())).expect("hello");
        assert_ne!(built.session_id(), &input.session_id);
        let parsed = ParsedHello::parse(built.message());
        let shares = parsed.key_shares();
        let x25519_public = shares
            .iter()
            .find(|(group, _)| *group == GROUP_X25519)
            .map(|(_, data)| data.as_slice())
            .expect("standalone x25519 share");
        let x25519_public: [u8; 32] = x25519_public.try_into().expect("32 bytes");
        assert_eq!(
            x25519_public,
            x25519_public_key(&input.standalone_x25519_private)
        );

        let shared = x25519_shared_secret(&server_private, &x25519_public).expect("shared");
        let session = open_client_hello_session(built.message(), built.random(), &shared)
            .expect("server opens session");
        assert_eq!(session.version, CLIENT_VERSION);
        assert_eq!(session.timestamp, input.unix_time);
        assert_eq!(session.short_id, short_id);
        assert_eq!(
            built.reality_auth_key().expect("auth key"),
            &reality_auth_key(&shared, built.random()).expect("auth key")
        );
    }

    #[test]
    fn hybrid_shared_secret_matches_server_encapsulation() {
        let config =
            ClientHelloConfig::new("example.com", FingerprintProfile::Chrome).expect("config");
        let input = material(13);
        let built = build_client_hello(&config, Some(input.clone())).expect("hello");
        let parsed = ParsedHello::parse(built.message());
        let hybrid = parsed
            .key_shares()
            .into_iter()
            .find(|(group, _)| *group == GROUP_X25519_MLKEM768)
            .map(|(_, data)| data)
            .expect("hybrid share");
        let (ciphertext, mlkem_secret) =
            ml_kem_768_encapsulate(&hybrid[..ML_KEM_768_PUBLIC_KEY_LEN]).expect("encapsulation");
        let server_x25519_private = [21_u8; 32];
        let server_x25519_public = x25519_public_key(&server_x25519_private);
        let mut server_share = Vec::new();
        server_share.extend_from_slice(ciphertext.as_ref());
        server_share.extend_from_slice(&server_x25519_public);
        let combined = built
            .hybrid_shared_secret(&server_share)
            .expect("shared secret");
        let mut expected = [0_u8; 64];
        expected[..32].copy_from_slice(mlkem_secret.expose());
        expected[32..].copy_from_slice(
            &x25519_shared_secret(
                &server_x25519_private,
                &x25519_public_key(&input.hybrid_x25519_private),
            )
            .expect("x25519"),
        );
        assert_eq!(combined, expected);
        assert!(built.hybrid_shared_secret(&server_share[..64]).is_err());
    }

    #[test]
    fn deterministic_material_is_stable_and_chrome_shuffle_varies() {
        let config =
            ClientHelloConfig::new("example.com", FingerprintProfile::Chrome).expect("config");
        let first = build_client_hello(&config, Some(material(3))).expect("first");
        let second = build_client_hello(&config, Some(material(3))).expect("second");
        assert_eq!(first.message(), second.message());
        let mut changed = material(3);
        changed.shuffle_seed = [99_u8; 32];
        let shuffled = build_client_hello(&config, Some(changed)).expect("shuffled");
        let order_a: Vec<u16> = ParsedHello::parse(first.message())
            .extensions
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        let order_b: Vec<u16> = ParsedHello::parse(shuffled.message())
            .extensions
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        assert_eq!(order_a.first(), Some(&0x4a4a));
        assert_eq!(order_b.first(), Some(&0x4a4a));
        assert_eq!(order_a.last(), Some(&0x5a5a));
        assert_eq!(order_b.last(), Some(&0x5a5a));
        assert_ne!(order_a, order_b);
        assert_eq!(order_a.len(), order_b.len());
    }

    #[test]
    fn invalid_configuration_is_refused() {
        assert!(matches!(
            FingerprintProfile::parse("opera"),
            Err(TlsError::UnsupportedFingerprint(_))
        ));
        assert_eq!(
            FingerprintProfile::parse("CHROME").expect("case-insensitive"),
            FingerprintProfile::Chrome
        );
        assert!(matches!(
            ClientHelloConfig::new("", FingerprintProfile::Chrome),
            Err(TlsError::InvalidServerName)
        ));
        assert!(matches!(
            ClientHelloConfig::new("127.0.0.1", FingerprintProfile::Chrome),
            Err(TlsError::InvalidServerName)
        ));
        assert!(matches!(
            ClientHelloConfig::new("bad name", FingerprintProfile::Chrome),
            Err(TlsError::InvalidServerName)
        ));
        let config =
            ClientHelloConfig::new("example.com", FingerprintProfile::Chrome).expect("config");
        assert!(matches!(
            config.clone().with_alpn(Vec::<String>::new()),
            Err(TlsError::InvalidAlpn)
        ));
        assert!(matches!(
            config.clone().with_alpn(["bad\r\n".to_string()]),
            Err(TlsError::InvalidAlpn)
        ));
        let single = config
            .with_alpn(["http/1.1".to_string()])
            .expect("single alpn");
        let built = build_client_hello(&single, Some(material(1))).expect("hello");
        let parsed = ParsedHello::parse(built.message());
        let alpn = parsed.extension(0x0010).expect("ALPN");
        assert_eq!(
            alpn,
            &[0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']
        );
        let mut bad_grease = material(1);
        bad_grease.grease = 0x1234;
        assert!(matches!(
            build_client_hello(&single, Some(bad_grease)),
            Err(TlsError::Unsupported(_))
        ));
    }
}
