//! The real client outbound connector: VLESS over raw TCP or XHTTP over TLS/REALITY.
//!
//! This ties the protocol and transport building blocks together for the client engine:
//! resolve and dial the server, run the REALITY TLS handshake when configured, open an
//! XHTTP `stream-one` upload/download pair with chunked bodies, write the VLESS request
//! header and validate the VLESS response header, wrap raw TCP Vision flows in the Vision
//! block encoder/decoder, then expose one `AsyncRead + AsyncWrite` stream carrying the target
//! payload.
//!
//! Invariants: configuration is validated before dialing; unsupported flows, encryption
//! modes and XHTTP modes fail closed instead of falling back to another transport;
//! Vision is only accepted over raw TCP and carries UDP in a single Mux session; credentials
//! never appear in error messages or `Debug`; the XHTTP upload half-close sends only the
//! HTTP terminating chunk and keeps the TLS stream open for the response.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use ordonnanz_core::Target;
use ordonnanz_protocols::mux::{
    MAX_METADATA_LEN, MuxFrame, MuxNetwork, OPTION_DATA, SessionStatus, XudpPacket,
};
use ordonnanz_protocols::reality::{decode_pqv, decode_public_key, parse_short_id};
use ordonnanz_protocols::vision::{MAX_BLOCK_CONTENT, VisionDecoder, VisionWriter};
use ordonnanz_protocols::vless::{
    Addons, Command, Request, Response, VlessError, decode_udp_datagram, encode_udp_datagram,
};
use ordonnanz_transport::tls::handshake::{
    PinnedCertificateVerifier, RealitySettings, TlsClientConfig, TlsKeyExchange, TlsSessionInfo,
    connect as tls_connect,
};
use ordonnanz_transport::tls::hello::{FingerprintProfile, SIG_ML_DSA_65, build_client_hello};
use ordonnanz_transport::xhttp::{
    ChunkedDecoder, H2Session, XhttpConfig, XhttpError, XhttpMode, encode_chunk, encode_last_chunk,
    parse_response_head, stream_one_request_head,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use ordonnanz_transport::TcpOptions;

/// Largest HTTP response head accepted before the chunked body begins.
const MAX_RESPONSE_HEAD: usize = 64 * 1024;
/// Largest plaintext slice encoded into one XHTTP chunk.
const MAX_CHUNK_PLAINTEXT: usize = 16 * 1024;

/// A client outbound stream: bytes written go to the target, bytes read come from it.
pub trait OutboundIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> OutboundIo for T {}

/// Reuse verified system roots for HTTP/1.1 and raw TLS over a profile stream.
pub(crate) fn system_tls_config(http: bool) -> Result<Arc<rustls::ClientConfig>, String> {
    static RAW_TLS: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    static HTTP_TLS: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let slot = if http { &HTTP_TLS } else { &RAW_TLS };
    let config = slot.get_or_init(|| build_system_tls_config(http, None));
    match config {
        Ok(config) => Ok(Arc::clone(config)),
        Err(error) => Err(error.clone()),
    }
}

#[allow(deprecated)] // ring is selected explicitly by ADR-0025 host builds.
fn build_system_tls_config(
    http: bool,
    require_hybrid: Option<bool>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return Err("no operating-system root certificates are available".to_string());
    }
    let mut roots = rustls::RootCertStore::empty();
    for certificate in loaded.certs {
        let _ = roots.add(certificate);
    }
    if roots.is_empty() {
        return Err("no usable operating-system root certificates are available".to_string());
    }
    let provider = match require_hybrid {
        Some(require) => ordonnanz_transport::rustls_provider::hybrid_provider(require),
        None => Arc::new(rustls::crypto::ring::default_provider()),
    };
    let versions = if require_hybrid == Some(true) {
        &[&rustls::version::TLS13]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|error| format!("cannot configure TLS: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if http {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    if require_hybrid == Some(true) {
        config.resumption = rustls::client::Resumption::disabled();
    }
    Ok(Arc::new(config))
}

/// Establish verified HTTPS to a target through an already opened stream.
/// The caller bounds this handshake with the same deadline as the HTTP exchange.
///
/// # Errors
///
/// Refuses invalid names, missing system roots and failed TLS handshakes.
pub async fn secure_https_stream(
    stream: Box<dyn OutboundIo>,
    host: &str,
) -> io::Result<Box<dyn OutboundIo>> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::other("invalid HTTPS host"))?;
    let config = tokio::task::spawn_blocking(|| system_tls_config(true))
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
    let stream = tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await?;
    Ok(Box::new(stream))
}

/// Establish HTTPS with system trust and return the authenticated key exchange group.
///
/// # Errors
/// Refuses failed handshakes and, in strict mode, any session without verified hybrid exchange.
pub async fn secure_https_stream_with_policy(
    stream: Box<dyn OutboundIo>,
    host: &str,
    require_hybrid: bool,
) -> io::Result<(Box<dyn OutboundIo>, Option<rustls::NamedGroup>)> {
    secure_verified_stream_with_policy(stream, host, require_hybrid, true).await
}

/// Establish a new verified service-test connection without using session tickets.
/// The shared system trust configuration and unrelated connectors are unchanged.
///
/// # Errors
/// Returns trust, handshake or required key exchange policy failures.
pub async fn fresh_https_stream_with_policy(
    stream: Box<dyn OutboundIo>,
    host: &str,
    require_hybrid: bool,
) -> io::Result<(Box<dyn OutboundIo>, Option<rustls::NamedGroup>)> {
    let config = verified_config(true, require_hybrid).await?;
    verified_handshake(stream, host, require_hybrid, without_resumption(config)).await
}

fn without_resumption(mut config: Arc<rustls::ClientConfig>) -> Arc<rustls::ClientConfig> {
    Arc::make_mut(&mut config).resumption = rustls::client::Resumption::disabled();
    config
}

/// Load system roots concurrently with the outbound dial. The handshake
/// checks the cached result and enforces the same policy on every connection.
///
/// # Errors
/// Returns an error when the system trust store cannot be loaded.
pub async fn prepare_https_policy(require_hybrid: bool) -> io::Result<()> {
    verified_config(true, require_hybrid).await.map(|_| ())
}

async fn verified_config(
    http: bool,
    require_hybrid: bool,
) -> io::Result<Arc<rustls::ClientConfig>> {
    static HTTP_WARN: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    static HTTP_REQUIRE: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    static STREAM_WARN: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    static STREAM_REQUIRE: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let slot = match (http, require_hybrid) {
        (true, false) => &HTTP_WARN,
        (true, true) => &HTTP_REQUIRE,
        (false, false) => &STREAM_WARN,
        (false, true) => &STREAM_REQUIRE,
    };
    if let Some(config) = slot.get() {
        return config.clone().map_err(io::Error::other);
    }
    tokio::task::spawn_blocking(move || {
        slot.get_or_init(|| build_system_tls_config(http, Some(require_hybrid)))
            .clone()
    })
    .await
    .map_err(io::Error::other)?
    .map_err(io::Error::other)
}

async fn secure_verified_stream_with_policy(
    stream: Box<dyn OutboundIo>,
    host: &str,
    require_hybrid: bool,
    http: bool,
) -> io::Result<(Box<dyn OutboundIo>, Option<rustls::NamedGroup>)> {
    let config = verified_config(http, require_hybrid).await?;
    verified_handshake(stream, host, require_hybrid, config).await
}

async fn verified_handshake(
    stream: Box<dyn OutboundIo>,
    host: &str,
    require_hybrid: bool,
    config: Arc<rustls::ClientConfig>,
) -> io::Result<(Box<dyn OutboundIo>, Option<rustls::NamedGroup>)> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::other("invalid HTTPS host"))?;
    let secured = tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await?;
    let group = secured
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    if require_hybrid && group != Some(rustls::NamedGroup::X25519MLKEM768) {
        return Err(io::Error::other(
            "TLS requires verified hybrid key exchange",
        ));
    }
    Ok((Box::new(secured), group))
}

/// REALITY handshake parameters for a client outbound.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RealityHelloConfig {
    /// Base64url X25519 public key (`pbk`).
    pub public_key: String,
    /// Hex short id (`sid`), zero-padded on the right.
    pub short_id: String,
    /// Optional base64url ML-DSA-65 verification key (`pqv`).
    pub pqv: Option<String>,
}

impl fmt::Debug for RealityHelloConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityHelloConfig")
            .field("public_key", &"<redacted>")
            .field("short_id", &self.short_id)
            .field("pqv_configured", &self.pqv.is_some())
            .finish()
    }
}

/// Server authentication verified during the TLS handshake, separate from key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAuthentication {
    /// A classical TLS signature or REALITY certificate proof was verified.
    Classical,
    /// An ML-DSA-65 TLS certificate signature was verified.
    MlDsa65Certificate,
    /// A REALITY ML-DSA-65 transcript signature was verified.
    RealityPqv,
}

/// The last authenticated TLS negotiation observed for an outbound connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsNegotiation {
    /// Key establishment selected by the peer.
    pub key_exchange: TlsKeyExchange,
    /// Server authentication verified by the handshake.
    pub authentication: TlsAuthentication,
    /// Whether the configured REALITY post-quantum authentication verified.
    pub reality_pqv_verified: bool,
}

impl TlsNegotiation {
    fn native(info: &TlsSessionInfo) -> Self {
        let authentication = if info.reality_pqv_verified {
            TlsAuthentication::RealityPqv
        } else if info.certificate_verify_scheme == SIG_ML_DSA_65 {
            TlsAuthentication::MlDsa65Certificate
        } else {
            TlsAuthentication::Classical
        };
        Self {
            key_exchange: info.key_exchange,
            authentication,
            reality_pqv_verified: info.reality_pqv_verified,
        }
    }

    fn ring(group: Option<rustls::NamedGroup>) -> Option<Self> {
        use rustls::NamedGroup;
        let key_exchange = match group? {
            NamedGroup::X25519MLKEM768 => TlsKeyExchange::X25519MlKem768,
            NamedGroup::X25519 => TlsKeyExchange::X25519,
            NamedGroup::secp256r1 | NamedGroup::secp384r1 => TlsKeyExchange::OtherClassical,
            _ => return None,
        };
        Some(Self {
            key_exchange,
            authentication: TlsAuthentication::Classical,
            reality_pqv_verified: false,
        })
    }
}

/// TLS settings for a client outbound with an explicit server trust source.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct TlsClientSettings {
    /// SNI server name.
    pub server_name: String,
    /// ClientHello fingerprint profile name; defaults to `chrome`.
    pub fingerprint: Option<String>,
    /// REALITY server authentication parameters.
    pub reality: Option<RealityHelloConfig>,
    /// SHA-256 fingerprint of the DER leaf certificate for plain TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<[u8; 32]>,
    /// Refuse a peer whose handshake selects a classical exchange.
    pub require_hybrid_key_exchange: bool,
    #[serde(skip)]
    latest_negotiation: Arc<Mutex<Option<TlsNegotiation>>>,
}

impl fmt::Debug for TlsClientSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsClientSettings")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("reality", &self.reality)
            .field("certificate_pinned", &self.certificate_sha256.is_some())
            .field(
                "require_hybrid_key_exchange",
                &self.require_hybrid_key_exchange,
            )
            .finish()
    }
}

impl TlsClientSettings {
    /// Build settings with backward-compatible key exchange preferences and no observations.
    pub fn new(
        server_name: String,
        fingerprint: Option<String>,
        reality: Option<RealityHelloConfig>,
    ) -> Self {
        Self {
            server_name,
            fingerprint,
            reality,
            certificate_sha256: None,
            require_hybrid_key_exchange: false,
            latest_negotiation: Arc::new(Mutex::new(None)),
        }
    }

    /// Read the last successful TLS negotiation from this connector and its clones.
    pub fn latest_negotiation(&self) -> Option<TlsNegotiation> {
        *self
            .latest_negotiation
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn record_negotiation(&self, negotiation: Option<TlsNegotiation>) {
        *self
            .latest_negotiation
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = negotiation;
    }

    pub(crate) fn record_verified_provider_group(&self, group: Option<rustls::NamedGroup>) {
        self.record_negotiation(TlsNegotiation::ring(group));
    }
}

impl PartialEq for TlsClientSettings {
    fn eq(&self, other: &Self) -> bool {
        self.server_name == other.server_name
            && self.fingerprint == other.fingerprint
            && self.reality == other.reality
            && self.certificate_sha256 == other.certificate_sha256
            && self.require_hybrid_key_exchange == other.require_hybrid_key_exchange
    }
}

impl Eq for TlsClientSettings {}

/// XHTTP stream-one transport settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct XhttpSettings {
    /// HTTP path, including an optional query string.
    pub path: Option<String>,
    /// Mode (`auto`, `stream-one`, ...); `auto` resolves to stream-one under REALITY.
    pub mode: Option<String>,
    /// Padding byte range, for example `100-1000`.
    pub x_padding_bytes: Option<String>,
    /// Host/authority override for the HTTP request.
    pub host: Option<String>,
}

/// How a VLESS outbound carries UDP.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VlessUdpMode {
    /// Use XUDP for Vision and ordinary length-prefixed datagrams otherwise.
    #[default]
    Auto,
    /// Disable UDP on this outbound.
    Disabled,
    /// Use an ordinary VLESS UDP association.
    LengthPrefixed,
    /// Use a single XUDP Mux session.
    Xudp,
}

impl VlessUdpMode {
    fn is_auto(&self) -> bool {
        *self == Self::Auto
    }
}

/// A parsed VLESS outbound configuration.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VlessOutboundConfig {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port; zero is refused.
    pub port: u16,
    /// VLESS UUID in 32-hex or 8-4-4-4-12 form.
    pub uuid: String,
    /// VLESS flow; `xtls-rprx-vision` is supported on raw TCP profiles.
    pub flow: Option<String>,
    /// UDP behavior selected by the profile.
    #[serde(default, skip_serializing_if = "VlessUdpMode::is_auto")]
    pub udp_mode: VlessUdpMode,
    /// Provider-supplied native 1-RTT encryption value, or `none`.
    pub encryption: Option<String>,
    /// TLS/REALITY settings; absent means a plain transport.
    pub tls: Option<TlsClientSettings>,
    /// XHTTP transport; absent means raw TCP.
    pub xhttp: Option<XhttpSettings>,
    /// Connection policy and evidence shared with this session's connector clones.
    #[serde(
        default,
        skip_serializing_if = "crate::OutboundPostQuantum::is_default"
    )]
    pub post_quantum: crate::OutboundPostQuantum,
    /// Optional Linux firewall mark applied to transport sockets before connecting.
    pub mark: Option<u32>,
}

impl fmt::Debug for VlessOutboundConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessOutboundConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"<redacted>")
            .field("flow", &self.flow)
            .field("udp_mode", &self.udp_mode)
            .field(
                "encryption_configured",
                &self.encryption.as_ref().is_some_and(|value| {
                    !value.trim().is_empty() && !value.eq_ignore_ascii_case("none")
                }),
            )
            .field("tls", &self.tls)
            .field("xhttp", &self.xhttp)
            .field("mark", &self.mark)
            .finish()
    }
}

impl VlessOutboundConfig {
    /// Pin the transport socket to a resolved endpoint while keeping the configured TLS
    /// name and XHTTP authority.
    pub fn pin_server(&mut self, endpoint: SocketAddr) {
        if self.tls.is_none() {
            if let Some(xhttp) = &mut self.xhttp {
                if xhttp
                    .host
                    .as_deref()
                    .is_none_or(|host| host.trim().is_empty())
                {
                    xhttp.host = Some(self.server.clone());
                }
            }
        }
        self.server = endpoint.ip().to_string();
        self.port = endpoint.port();
    }

    /// Whether this outbound is configured to carry UDP on supported destination ports.
    pub fn supports_udp_association(&self) -> bool {
        normalized_vision_flow(self).is_ok_and(|flow| self.uses_xudp(flow).is_ok())
    }

    fn uses_xudp(&self, flow: Option<&str>) -> Result<bool, OutboundError> {
        match self.udp_mode {
            VlessUdpMode::Auto => Ok(flow.is_some()),
            VlessUdpMode::Xudp => Ok(true),
            VlessUdpMode::LengthPrefixed if flow.is_none() => Ok(false),
            VlessUdpMode::LengthPrefixed => Err(OutboundError::Unsupported(
                "VLESS Vision requires XUDP to carry UDP".into(),
            )),
            VlessUdpMode::Disabled => Err(OutboundError::Unsupported(
                "UDP is disabled for this VLESS profile".into(),
            )),
        }
    }
}

/// Why a client outbound connection failed.
#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    /// The configuration selects a protocol, flow, cipher or transport mode this build
    /// does not implement.
    #[error("unsupported outbound setting: {0}")]
    Unsupported(String),
    /// A required field is missing or malformed.
    #[error("invalid outbound configuration: {0}")]
    InvalidConfig(String),
    /// The UUID text is not 16 bytes of hex.
    #[error("invalid VLESS UUID")]
    InvalidUuid,
    /// The operating-system random source failed while choosing padding.
    #[error("random source failed: {0}")]
    Random(String),
    /// Server name resolution failed.
    #[error("cannot resolve server `{0}`: {1}")]
    Resolve(String, String),
    /// Transport I/O failed.
    #[error("outbound I/O error: {0}")]
    Io(#[from] io::Error),
    /// REALITY session sealing or parameter parsing failed.
    #[error("REALITY error: {0}")]
    Reality(#[from] ordonnanz_protocols::reality::RealityError),
    /// The TLS handshake failed.
    #[error("TLS error: {0}")]
    Tls(#[from] ordonnanz_transport::tls::TlsError),
    /// XHTTP framing failed.
    #[error("XHTTP error: {0}")]
    Xhttp(#[from] XhttpError),
    /// VLESS header encoding or validation failed.
    #[error("VLESS error: {0}")]
    Vless(#[from] VlessError),
    /// XUDP framing failed.
    #[error("XUDP error: {0}")]
    Xudp(#[from] ordonnanz_protocols::mux::MuxError),
    /// The server answered the XHTTP request with a non-200 status.
    #[error("XHTTP server returned HTTP status {0}")]
    HttpStatus(u16),
    /// The server closed or sent a truncated response.
    #[error("outbound server closed the stream unexpectedly")]
    UnexpectedEof,
}

/// Parse a VLESS UUID from hyphenated or compact hex.
///
/// # Errors
///
/// Returns [`OutboundError::InvalidUuid`] when the text is not 16 bytes of hex.
pub fn parse_uuid(text: &str) -> Result<[u8; 16], OutboundError> {
    let compact: String = text.chars().filter(|character| *character != '-').collect();
    if compact.len() != 32 {
        return Err(OutboundError::InvalidUuid);
    }
    let mut uuid = [0_u8; 16];
    for (index, slot) in uuid.iter_mut().enumerate() {
        let high = hex_nibble(compact.as_bytes()[index * 2]).ok_or(OutboundError::InvalidUuid)?;
        let low =
            hex_nibble(compact.as_bytes()[index * 2 + 1]).ok_or(OutboundError::InvalidUuid)?;
        *slot = (high << 4) | low;
    }
    Ok(uuid)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Resolve the configured server to one socket address.
///
/// # Errors
///
/// Returns [`OutboundError::InvalidConfig`] for an empty host or zero port, and
/// [`OutboundError::Resolve`] when name resolution fails or yields no address.
pub async fn resolve_server(config: &VlessOutboundConfig) -> Result<SocketAddr, OutboundError> {
    resolve_endpoint(&config.server, config.port).await
}

pub(crate) async fn resolve_endpoint(server: &str, port: u16) -> Result<SocketAddr, OutboundError> {
    if server.trim().is_empty() {
        return Err(OutboundError::InvalidConfig(
            "server host is empty".to_string(),
        ));
    }
    if port == 0 {
        return Err(OutboundError::InvalidConfig(
            "server port is zero".to_string(),
        ));
    }
    if let Ok(address) = server.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, port));
    }
    let mut addresses = tokio::net::lookup_host((server, port))
        .await
        .map_err(|error| OutboundError::Resolve(server.to_string(), error.to_string()))?;
    addresses.next().ok_or_else(|| {
        OutboundError::Resolve(server.to_string(), "no address returned".to_string())
    })
}

/// Small HTTP/2 session cache owned by one running tunnel. Each new destination
/// still gets a separate VLESS request. No destination data is cached.
#[derive(Clone, Default)]
pub struct XhttpPool(Arc<Mutex<Vec<WarmSession>>>);

impl fmt::Debug for XhttpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XhttpPool").finish_non_exhaustive()
    }
}

struct WarmSession {
    config: VlessOutboundConfig,
    generation: u64,
    tag: String,
    session: H2Session,
    created: tokio::time::Instant,
}

const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30);

impl XhttpPool {
    fn lookup(
        &self,
        config: &VlessOutboundConfig,
        generation: u64,
        tag: &str,
    ) -> Option<H2Session> {
        let sessions = self.0.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .iter()
            .rev()
            .find(|e| {
                e.generation == generation
                    && e.tag == tag
                    && e.created.elapsed() < MAX_AGE
                    && e.config == *config
                    && e.session.available()
            })
            .map(|e| e.session.clone())
    }

    fn remember(
        &self,
        config: &VlessOutboundConfig,
        generation: u64,
        tag: &str,
        session: H2Session,
    ) {
        let mut sessions = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.is_empty() {
            let weak = Arc::downgrade(&self.0);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    let Some(pool) = weak.upgrade() else { break };
                    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
                    entries.retain(|e| e.created.elapsed() < MAX_AGE);
                    if entries.is_empty() {
                        break;
                    }
                }
            });
        }
        if sessions.len() >= 4 {
            sessions.remove(0);
        }
        sessions.push(WarmSession {
            config: config.clone(),
            generation,
            tag: tag.to_owned(),
            session,
            created: tokio::time::Instant::now(),
        });
    }

    /// Connect a TCP destination using a matching tunnel transport when possible.
    ///
    /// # Errors
    /// Same validation and connection errors as [`connect_vless_outbound`].
    pub async fn connect(
        &self,
        config: &VlessOutboundConfig,
        target: Target,
        generation: u64,
        tag: &str,
    ) -> Result<Box<dyn OutboundIo>, OutboundError> {
        if config.tls.is_none() || config.xhttp.is_none() {
            return connect_vless_outbound(config, target).await;
        }
        normalized_vision_flow(config)?;
        let request = Request::connect(parse_uuid(&config.uuid)?, target);
        open_vless_request_inner(config, request, Some((self, generation, tag))).await
    }
}

/// Open a VLESS connection to `target` through the configured outbound.
///
/// The returned stream carries target payload bytes in both directions; the VLESS request
/// and response headers and any XHTTP framing are already handled.
///
/// # Errors
///
/// Returns [`OutboundError`] when configuration validation, resolution, dialing, the
/// REALITY/TLS handshake, XHTTP framing or the VLESS header exchange fails.
pub async fn connect_vless_outbound(
    config: &VlessOutboundConfig,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let user_id = parse_uuid(&config.uuid)?;
    let flow = normalized_vision_flow(config)?;
    let mut request = Request::connect(user_id, target);
    if flow.is_some() {
        request.addons = Addons::flow("xtls-rprx-vision");
    }
    let stream = open_vless_request(config, request).await?;
    if flow.is_some() {
        Ok(Box::new(VisionStream::new(stream, user_id)))
    } else {
        Ok(Box::new(stream))
    }
}

fn normalized_vision_flow(config: &VlessOutboundConfig) -> Result<Option<&str>, OutboundError> {
    let Some(flow) = config
        .flow
        .as_deref()
        .map(str::trim)
        .filter(|flow| !flow.is_empty())
    else {
        return Ok(None);
    };
    if !matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
        return Err(OutboundError::Unsupported(format!(
            "VLESS flow `{flow}` is not implemented yet"
        )));
    }
    if config.xhttp.is_some() {
        return Err(OutboundError::Unsupported(
            "VLESS Vision flow requires raw TCP transport, not XHTTP".to_string(),
        ));
    }
    Ok(Some(flow))
}

/// A Vision-framed VLESS stream over raw TCP.
struct VisionStream<S> {
    inner: S,
    writer: VisionWriter,
    decoder: VisionDecoder,
    tls_like: Option<bool>,
    pending_write: Vec<u8>,
    pending_offset: usize,
    pending_original: usize,
    decoded: Vec<u8>,
    decoded_offset: usize,
}

impl<S> VisionStream<S> {
    fn new(inner: S, user_id: [u8; 16]) -> Self {
        Self {
            inner,
            writer: VisionWriter::new(user_id),
            decoder: VisionDecoder::new(user_id),
            tls_like: None,
            pending_write: Vec::new(),
            pending_offset: 0,
            pending_original: 0,
            decoded: Vec::new(),
            decoded_offset: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VisionStream<S> {
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending_write.len() {
            let start = self.pending_offset;
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_write[start..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision stream write made no progress",
                    )));
                }
                Poll::Ready(Ok(written)) => self.pending_offset += written,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn clear_pending(&mut self) {
        self.pending_write.clear();
        self.pending_offset = 0;
        self.pending_original = 0;
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.decoded_offset < this.decoded.len() {
                let available = &this.decoded[this.decoded_offset..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                this.decoded_offset += take;
                if this.decoded_offset >= this.decoded.len() {
                    this.decoded.clear();
                    this.decoded_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let mut raw = [0_u8; 8192];
            let mut read_buf = ReadBuf::new(&mut raw);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    match this.decoder.feed(filled) {
                        Ok(decoded) => {
                            if !decoded.content.is_empty() {
                                this.decoded = decoded.content;
                                this.decoded_offset = 0;
                            }
                        }
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("Vision stream decode failed: {error}"),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.pending_write.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let accepted = this.pending_original;
                    this.clear_pending();
                    return Poll::Ready(Ok(accepted));
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let tls_like = *this.tls_like.get_or_insert_with(|| {
            buf.len() >= 2
                && ((buf[0] == 0x16 && buf[1] == 0x03) || (buf[0] == 0x17 && buf[1] == 0x03))
        });
        let take = buf.len().min(MAX_BLOCK_CONTENT);
        let mut entropy_failed = false;
        let framed = {
            let mut entropy = || match getrandom::u32() {
                Ok(value) => value,
                Err(_) => {
                    entropy_failed = true;
                    0
                }
            };
            this.writer
                .write_chunk(&buf[..take], tls_like, false, &mut entropy)
        };
        if entropy_failed {
            return Poll::Ready(Err(io::Error::other("Vision stream random source failed")));
        }
        let framed = match framed {
            Ok(framed) => framed,
            Err(error) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Vision stream encode failed: {error}"),
                )));
            }
        };
        this.pending_write = framed;
        this.pending_offset = 0;
        this.pending_original = take;
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                this.clear_pending();
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_write.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => this.clear_pending(),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_write.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => this.clear_pending(),
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// A VLESS UDP association carried over the same TCP/XHTTP stream.
pub struct VlessUdpClient {
    inner: Box<dyn OutboundIo>,
    send_mode: VlessUdpSendMode,
    xudp: bool,
}

impl VlessUdpClient {
    /// Send one datagram using the association's framing.
    ///
    /// # Errors
    ///
    /// Returns an I/O or VLESS framing error.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), OutboundError> {
        self.send_mode.send(&mut self.inner, payload).await
    }

    /// Read one datagram using the association's framing.
    ///
    /// # Errors
    ///
    /// Returns an I/O or VLESS framing error.
    pub async fn recv(&mut self) -> Result<Vec<u8>, OutboundError> {
        read_vless_udp(&mut self.inner, self.xudp).await
    }

    /// Split the association into concurrent send and receive halves.
    pub fn into_halves(self) -> (VlessUdpWriter, VlessUdpReader) {
        let (reader, writer) = tokio::io::split(self.inner);
        (
            VlessUdpWriter {
                inner: writer,
                mode: self.send_mode,
            },
            VlessUdpReader {
                inner: reader,
                xudp: self.xudp,
            },
        )
    }
}

/// Sending half of a VLESS UDP association.
pub struct VlessUdpWriter {
    inner: tokio::io::WriteHalf<Box<dyn OutboundIo>>,
    mode: VlessUdpSendMode,
}

impl VlessUdpWriter {
    /// Send one datagram using the association's framing.
    ///
    /// # Errors
    ///
    /// Returns an I/O or VLESS framing error.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), OutboundError> {
        self.mode.send(&mut self.inner, payload).await
    }
}

/// Receiving half of a VLESS UDP association.
pub struct VlessUdpReader {
    inner: tokio::io::ReadHalf<Box<dyn OutboundIo>>,
    xudp: bool,
}

impl VlessUdpReader {
    /// Read one datagram using the association's framing.
    ///
    /// # Errors
    ///
    /// Returns an I/O or VLESS framing error.
    pub async fn recv(&mut self) -> Result<Vec<u8>, OutboundError> {
        read_vless_udp(&mut self.inner, self.xudp).await
    }
}

enum VlessUdpSendMode {
    LengthPrefixed,
    // The first packet opens the association and carries the destination.
    Xudp { first_target: Option<Target> },
}

impl VlessUdpSendMode {
    async fn send<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
    ) -> Result<(), OutboundError> {
        let frame = match self {
            Self::LengthPrefixed => encode_udp_datagram(payload)?,
            Self::Xudp { first_target } => MuxFrame {
                session_id: 0,
                status: if first_target.is_some() {
                    SessionStatus::New
                } else {
                    SessionStatus::Keep
                },
                option: OPTION_DATA,
                target: first_target.clone().map(|target| (MuxNetwork::Udp, target)),
                payload: payload.to_vec(),
            }
            .encode()?,
        };
        writer.write_all(&frame).await?;
        writer.flush().await?;
        if let Self::Xudp { first_target } = self {
            *first_target = None;
        }
        Ok(())
    }
}

async fn read_vless_udp<R: AsyncRead + Unpin>(
    reader: &mut R,
    xudp: bool,
) -> Result<Vec<u8>, OutboundError> {
    if !xudp {
        return read_udp_datagram(reader).await;
    }
    loop {
        let metadata_len = usize::from(reader.read_u16().await?);
        if !(4..=MAX_METADATA_LEN).contains(&metadata_len) {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "invalid XUDP metadata length").into(),
            );
        }
        let mut frame = vec![0; 2 + metadata_len];
        frame[..2].copy_from_slice(&(metadata_len as u16).to_be_bytes());
        reader.read_exact(&mut frame[2..]).await?;
        let status = frame[4];
        let option = frame[5];
        if status == SessionStatus::End as u8 {
            return Err(OutboundError::UnexpectedEof);
        }
        if !matches!(option, 0 | OPTION_DATA) {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "invalid XUDP response option").into(),
            );
        }
        if option == OPTION_DATA {
            let size = reader.read_u16().await?;
            frame.extend_from_slice(&size.to_be_bytes());
            let payload_start = frame.len();
            frame.resize(payload_start + usize::from(size), 0);
            reader.read_exact(&mut frame[payload_start..]).await?;
        }
        if status == SessionStatus::KeepAlive as u8 {
            continue;
        }
        if status != SessionStatus::Keep as u8 || frame[2..4] != [0, 0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XUDP response session",
            )
            .into());
        }
        if option == OPTION_DATA {
            let (packet, _, _) = XudpPacket::decode(&frame)?;
            return Ok(packet.payload);
        }
    }
}

async fn read_udp_datagram<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, OutboundError> {
    let mut length = [0_u8; 2];
    reader.read_exact(&mut length).await?;
    let size = usize::from(u16::from_be_bytes(length));
    let mut frame = vec![0_u8; 2 + size];
    frame[..2].copy_from_slice(&length);
    reader.read_exact(&mut frame[2..]).await?;
    let (payload, consumed) = decode_udp_datagram(&frame)?;
    if consumed != frame.len() {
        return Err(OutboundError::InvalidConfig(
            "VLESS UDP frame has trailing bytes".to_string(),
        ));
    }
    Ok(payload)
}

/// Open a VLESS UDP association to `target` through the configured outbound.
///
/// # Errors
///
/// Same failure modes as [`connect_vless_outbound`].
pub async fn connect_vless_udp(
    config: &VlessOutboundConfig,
    target: Target,
) -> Result<VlessUdpClient, OutboundError> {
    let flow = normalized_vision_flow(config)?;
    let xudp = config.uses_xudp(flow)?;
    let user_id = parse_uuid(&config.uuid)?;
    if xudp {
        if flow == Some("xtls-rprx-vision") && target.port == 443 {
            return Err(OutboundError::Unsupported(
                "this VLESS Vision flow disallows UDP to port 443".into(),
            ));
        }
        let mut request = Request::udp(user_id, target.clone());
        request.command = Command::Mux;
        request.target = None;
        if flow.is_some() {
            request.addons = Addons::flow("xtls-rprx-vision");
        }
        let stream = open_vless_request(config, request).await?;
        let inner: Box<dyn OutboundIo> = if flow.is_some() {
            Box::new(VisionStream::new(stream, user_id))
        } else {
            stream
        };
        return Ok(VlessUdpClient {
            inner,
            send_mode: VlessUdpSendMode::Xudp {
                first_target: Some(target),
            },
            xudp: true,
        });
    }
    let stream = open_vless_request(config, Request::udp(user_id, target)).await?;
    Ok(VlessUdpClient {
        inner: stream,
        send_mode: VlessUdpSendMode::LengthPrefixed,
        xudp: false,
    })
}

async fn open_vless_request(
    config: &VlessOutboundConfig,
    request: Request,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    open_vless_request_inner(config, request, None).await
}

async fn open_vless_request_inner(
    config: &VlessOutboundConfig,
    request: Request,
    pool: Option<(&XhttpPool, u64, &str)>,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    use ordonnanz_protocols::vless::encryption;
    let key = encryption::parse(config.encryption.as_deref())
        .map_err(|error| OutboundError::Unsupported(error.to_string()))?;
    if config.post_quantum.require_hybrid_key_exchange && key.is_none() && config.tls.is_none() {
        return Err(OutboundError::InvalidConfig(
            "ORD3111: this VLESS outbound cannot establish a hybrid session".into(),
        ));
    }
    if key.is_some() && normalized_vision_flow(config)?.is_some() {
        return Err(OutboundError::Unsupported(
            "VLESS Encryption requires the VLESS flow to be unset".into(),
        ));
    }
    let mut tls_config = build_tls_config(config)?;
    if let Some(tls) = &mut tls_config {
        tls.require_hybrid_key_exchange |= config.post_quantum.require_hybrid_key_exchange;
    }
    let xhttp = build_xhttp_config(config, tls_config.is_some())?;

    let warm = if let (Some((pool, generation, tag)), Some((settings, host))) = (pool, &xhttp) {
        if let Some(session) = pool.lookup(config, generation, tag) {
            let authority = xhttp_authority(config, host.as_deref());
            let padding = settings.padding.choose(random_u32()?);
            // Retry only before handing any target bytes to the HTTP/2 stream.
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                session.open(settings, "https", &authority, padding),
            )
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        }
    } else {
        None
    };
    let inner: Box<dyn OutboundIo> = if let Some(stream) = warm {
        Box::new(stream)
    } else {
        open_transport(config, tls_config, xhttp, pool).await?
    };
    let inner: Box<dyn OutboundIo> = match key {
        Some(key) => Box::new(encryption::connect(inner, &key).await?),
        None => inner,
    };
    let stream = start_vless(inner, request).await?;
    config.post_quantum.confirm();
    Ok(Box::new(stream))
}

async fn open_transport(
    config: &VlessOutboundConfig,
    tls_config: Option<TlsClientConfig>,
    xhttp: Option<(XhttpConfig, Option<String>)>,
    pool: Option<(&XhttpPool, u64, &str)>,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let address = resolve_server(config).await?;
    let options = TcpOptions {
        mark: config.mark,
        ..TcpOptions::default()
    };
    let tcp = ordonnanz_transport::dial(address, options).await?;

    let inner: Box<dyn OutboundIo> = if let Some(tls_config) = tls_config {
        let (stream, info) = tls_connect(tcp, &tls_config, None).await?;
        if xhttp.is_some() && tls_config.reality.is_none() && info.alpn.as_deref() != Some("h2") {
            return Err(OutboundError::InvalidConfig(
                "XHTTP over pinned TLS requires the server to negotiate h2".into(),
            ));
        }
        if let Some(settings) = &config.tls {
            settings.record_negotiation(Some(TlsNegotiation::native(&info)));
        }
        Box::new(stream)
    } else {
        Box::new(tcp)
    };

    let inner: Box<dyn OutboundIo> = if let Some((xhttp_config, host)) = xhttp {
        let scheme = if config.tls.is_some() {
            "https"
        } else {
            "http"
        };
        let authority = xhttp_authority(config, host.as_deref());
        let padding = xhttp_config.padding.choose(random_u32()?);
        // Xray chooses HTTP/2 for XHTTP over REALITY/TLS (HTTP/1.1 only for plaintext).
        if config.tls.is_some() {
            let session = H2Session::connect(inner).await?;
            let stream = session
                .open(&xhttp_config, scheme, &authority, padding)
                .await?;
            if let Some((pool, generation, tag)) = pool {
                pool.remember(config, generation, tag, session);
            }
            Box::new(stream)
        } else {
            Box::new(XhttpStream::open(inner, &xhttp_config, scheme, &authority, padding).await?)
        }
    } else {
        inner
    };
    Ok(inner)
}

fn xhttp_authority(config: &VlessOutboundConfig, host: Option<&str>) -> String {
    if let Some(host) = host.map(str::trim).filter(|host| !host.is_empty()) {
        return host.to_string();
    }
    if let Some(tls) = &config.tls {
        return tls.server_name.clone();
    }
    config.server.clone()
}

fn random_u32() -> Result<u32, OutboundError> {
    getrandom::u32().map_err(|error| OutboundError::Random(error.to_string()))
}

fn build_tls_config(
    config: &VlessOutboundConfig,
) -> Result<Option<TlsClientConfig>, OutboundError> {
    tls_configuration(config.tls.as_ref(), config.xhttp.is_some())
}

fn tls_configuration(
    settings: Option<&TlsClientSettings>,
    wants_h2: bool,
) -> Result<Option<TlsClientConfig>, OutboundError> {
    let Some(tls) = settings else {
        return Ok(None);
    };
    let fingerprint_name = tls.fingerprint.as_deref().unwrap_or("chrome");
    let fingerprint = tls_fingerprint(fingerprint_name)?;
    let mut client_config = TlsClientConfig::new(tls.server_name.clone(), fingerprint)
        .map_err(|error| OutboundError::InvalidConfig(error.to_string()))?;
    client_config.require_hybrid_key_exchange = tls.require_hybrid_key_exchange;
    let Some(reality) = &tls.reality else {
        let pin = tls.certificate_sha256.ok_or_else(|| {
            OutboundError::Unsupported(
                "plain TLS requires a SHA-256 fingerprint of the server certificate".to_string(),
            )
        })?;
        if wants_h2 {
            client_config.alpn = vec!["h2".into()];
        }
        return Ok(Some(client_config.with_verifier(Arc::new(
            PinnedCertificateVerifier::from_sha256(pin),
        ))));
    };
    if tls.certificate_sha256.is_some() {
        return Err(OutboundError::InvalidConfig(
            "choose either a TLS certificate fingerprint or REALITY authentication".to_string(),
        ));
    }
    let public_key = decode_public_key(&reality.public_key)?;
    let short_id = parse_short_id(&reality.short_id)?;
    let pqv = match reality.pqv.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => Some(decode_pqv(value)?),
        _ => None,
    };
    // Validate the REALITY parameters can build a ClientHello without dialing yet.
    let hello = ordonnanz_transport::tls::hello::ClientHelloConfig {
        server_name: client_config.server_name.clone(),
        fingerprint: client_config.fingerprint,
        alpn: client_config.alpn.clone(),
        reality: Some(ordonnanz_transport::tls::hello::RealityHello {
            public_key,
            short_id,
        }),
    };
    build_client_hello(&hello, None)?;
    Ok(Some(client_config.with_reality(RealitySettings {
        public_key,
        short_id,
        pqv,
    })))
}

fn tls_fingerprint(name: &str) -> Result<FingerprintProfile, OutboundError> {
    if !name.trim().eq_ignore_ascii_case("random") {
        return Ok(FingerprintProfile::parse(name)?);
    }
    static RANDOM_FINGERPRINT: OnceLock<FingerprintProfile> = OnceLock::new();
    if let Some(profile) = RANDOM_FINGERPRINT.get() {
        return Ok(*profile);
    }
    let profiles = [
        FingerprintProfile::Chrome,
        FingerprintProfile::Firefox,
        FingerprintProfile::Safari,
    ];
    let index = (random_u32()? % profiles.len() as u32) as usize;
    Ok(*RANDOM_FINGERPRINT.get_or_init(|| profiles[index]))
}

pub(crate) async fn secure_upstream_stream(
    socket: tokio::net::TcpStream,
    settings: Option<&TlsClientSettings>,
    http: bool,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let Some(settings) = settings else {
        return Ok(Box::new(socket));
    };
    let (stream, negotiation): (Box<dyn OutboundIo>, _) = if settings.certificate_sha256.is_none()
        && settings.reality.is_none()
    {
        let (stream, group) = secure_verified_stream_with_policy(
            Box::new(socket),
            &settings.server_name,
            settings.require_hybrid_key_exchange,
            http,
        )
        .await?;
        (stream, TlsNegotiation::ring(group))
    } else {
        let mut config = tls_configuration(Some(settings), false)?
            .ok_or_else(|| OutboundError::InvalidConfig("missing upstream TLS settings".into()))?;
        if http {
            config.alpn = vec!["http/1.1".into()];
        }
        let (stream, info) = tls_connect(socket, &config, None).await?;
        (Box::new(stream), Some(TlsNegotiation::native(&info)))
    };
    settings.record_negotiation(negotiation);
    Ok(stream)
}

fn build_xhttp_config(
    config: &VlessOutboundConfig,
    reality: bool,
) -> Result<Option<(XhttpConfig, Option<String>)>, OutboundError> {
    let Some(xhttp) = &config.xhttp else {
        return Ok(None);
    };
    let settings = XhttpConfig::from_settings(
        xhttp.path.as_deref(),
        xhttp.mode.as_deref(),
        xhttp.x_padding_bytes.as_deref(),
    )?;
    let effective = settings.effective_mode(reality, false);
    if effective != XhttpMode::StreamOne {
        return Err(OutboundError::Unsupported(format!(
            "XHTTP mode `{effective:?}` is not implemented yet; only stream-one is supported"
        )));
    }
    Ok(Some((settings, xhttp.host.clone())))
}

/// Open the XHTTP stream-one request and return a bidirectional chunked stream.
///
/// The request head is written before this returns. Upload writes are chunk-encoded;
/// `poll_shutdown` writes the terminating zero-length chunk without closing the underlying
/// TLS stream, so the response body stays readable.
pub struct XhttpStream<S> {
    inner: S,
    head_buffer: Vec<u8>,
    head_done: bool,
    decoder: ChunkedDecoder,
    read_buffer: Vec<u8>,
    read_position: usize,
    write_pending: Vec<u8>,
    write_offset: usize,
    upload_closed: bool,
    decoder_finished: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> XhttpStream<S> {
    /// Send the stream-one request head over `inner`.
    ///
    /// # Errors
    ///
    /// Returns [`OutboundError`] when the request head cannot be encoded or written.
    pub async fn open(
        mut inner: S,
        config: &XhttpConfig,
        scheme: &str,
        authority: &str,
        padding_len: u32,
    ) -> Result<Self, OutboundError> {
        let head = stream_one_request_head(config, scheme, authority, padding_len)?;
        inner.write_all(&head).await?;
        inner.flush().await?;
        Ok(Self {
            inner,
            head_buffer: Vec::new(),
            head_done: false,
            decoder: ChunkedDecoder::new(),
            read_buffer: Vec::new(),
            read_position: 0,
            write_pending: Vec::new(),
            write_offset: 0,
            upload_closed: false,
            decoder_finished: false,
        })
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_pending.len() {
            let offset = self.write_offset;
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_pending[offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_pending.clear();
                    self.write_offset = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.write_pending.clear();
                    self.write_offset = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "XHTTP transport accepted no bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => self.write_offset += written,
            }
        }
        self.write_pending.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn finish_head(&mut self, header_end: usize) -> io::Result<()> {
        let head = &self.head_buffer[..header_end];
        let parsed = parse_response_head(head).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                OutboundError::Xhttp(error).to_string(),
            )
        })?;
        if parsed.status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                OutboundError::HttpStatus(parsed.status).to_string(),
            ));
        }
        let leftover = self.head_buffer.split_off(header_end);
        self.head_buffer.clear();
        self.head_done = true;
        if !leftover.is_empty() {
            let decoded = self.decoder.push(&leftover).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    OutboundError::Xhttp(error).to_string(),
                )
            })?;
            self.read_buffer.extend_from_slice(&decoded);
            self.decoder_finished = self.decoder.is_finished();
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for XhttpStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_position < this.read_buffer.len() {
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let available = &this.read_buffer[this.read_position..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                this.read_position += take;
                if this.read_position == this.read_buffer.len() {
                    this.read_buffer.clear();
                    this.read_position = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.decoder_finished {
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut temp = [0_u8; 4096];
            let mut read_buf = ReadBuf::new(&mut temp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            OutboundError::UnexpectedEof.to_string(),
                        )));
                    }
                    if !this.head_done {
                        this.head_buffer.extend_from_slice(filled);
                        if let Some(index) = find_header_end(&this.head_buffer) {
                            if let Err(error) = this.finish_head(index + 4) {
                                return Poll::Ready(Err(error));
                            }
                            continue;
                        }
                        if this.head_buffer.len() > MAX_RESPONSE_HEAD {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                OutboundError::InvalidConfig(
                                    "HTTP response head exceeds 64 KiB".to_string(),
                                )
                                .to_string(),
                            )));
                        }
                    } else {
                        let decoded = match this.decoder.push(filled) {
                            Ok(decoded) => decoded,
                            Err(error) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    OutboundError::Xhttp(error).to_string(),
                                )));
                            }
                        };
                        if !decoded.is_empty() {
                            this.read_buffer.extend_from_slice(&decoded);
                        }
                        this.decoder_finished = this.decoder.is_finished();
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for XhttpStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.upload_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP upload stream is closed",
            )));
        }
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_CHUNK_PLAINTEXT);
        let encoded = encode_chunk(&buf[..take]);
        this.write_pending = encoded;
        this.write_offset = 0;
        if let Poll::Ready(Err(error)) = this.poll_flush_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.upload_closed {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            this.write_pending = encode_last_chunk().to_vec();
            this.write_offset = 0;
            this.upload_closed = true;
        }
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // Deliberately keep the inner TLS/HTTP connection open: the response body is
            // still read until its own terminating chunk.
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
        }
    }
}

/// A stream after the VLESS request header has been sent. The VLESS response header is read
/// lazily on the first read, because the reference server flushes it together with the first
/// response payload and a client that waited before sending uplink data would deadlock.
pub struct VlessClientStream<S> {
    inner: S,
    version: u8,
    response_raw: Vec<u8>,
    response_ready: bool,
}

impl<S> VlessClientStream<S> {
    /// Borrow the transport underneath the VLESS stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> VlessClientStream<S> {
    fn poll_response_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.response_ready {
            if self.response_raw.len() < 2 {
                let mut byte = [0_u8; 1];
                let mut read_buf = ReadBuf::new(&mut byte);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        if read_buf.filled().is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                OutboundError::UnexpectedEof.to_string(),
                            )));
                        }
                        self.response_raw.push(byte[0]);
                    }
                }
                continue;
            }
            let total = 2 + usize::from(self.response_raw[1]);
            if self.response_raw.len() < total {
                let remaining = total - self.response_raw.len();
                let mut temp = [0_u8; 255];
                let limit = remaining.min(temp.len());
                let mut read_buf = ReadBuf::new(&mut temp[..limit]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                OutboundError::UnexpectedEof.to_string(),
                            )));
                        }
                        self.response_raw.extend_from_slice(filled);
                    }
                }
                continue;
            }
            if let Err(error) = Response::decode(&self.response_raw, self.version) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    OutboundError::Vless(error).to_string(),
                )));
            }
            self.response_ready = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.poll_response_header(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn start_vless<S: AsyncRead + AsyncWrite + Unpin>(
    mut inner: S,
    request: Request,
) -> Result<VlessClientStream<S>, OutboundError> {
    let version = request.version;
    let header = request.encode()?;
    inner.write_all(&header).await?;
    inner.flush().await?;
    Ok(VlessClientStream {
        inner,
        version,
        response_raw: Vec::new(),
        response_ready: false,
    })
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::{Host, Target};
    use ordonnanz_protocols::vless::{Addons, Command};
    use ordonnanz_transport::xhttp::stream_one_response_head;
    use tokio::io::duplex;
    use tokio::net::TcpListener;

    fn target() -> Target {
        Target::new(Host::Domain("canary.example".to_string()), 443)
    }

    #[test]
    fn observed_tls_authentication_is_independent_of_the_group() {
        let verified =
            TlsNegotiation::ring(Some(rustls::NamedGroup::X25519MLKEM768)).expect("hybrid group");
        assert_eq!(verified.key_exchange, TlsKeyExchange::X25519MlKem768);
        assert_eq!(verified.authentication, TlsAuthentication::Classical);
        let classical =
            TlsNegotiation::ring(Some(rustls::NamedGroup::secp256r1)).expect("classical group");
        assert_eq!(classical.key_exchange, TlsKeyExchange::OtherClassical);
        assert!(TlsNegotiation::ring(None).is_none());
    }

    fn config_no_tls() -> VlessOutboundConfig {
        VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: 0,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn xhttp_cache_is_bounded_and_isolates_profiles_and_generations() {
        let pool = XhttpPool::default();
        let config = config_no_tls();
        let (client, _peer) = duplex(8192);
        let session = H2Session::connect(client).await.unwrap();
        for n in 0..5 {
            pool.remember(&config, 1, &format!("exit{n}"), session.clone());
        }
        assert!(pool.lookup(&config, 1, "exit0").is_none());
        assert!(pool.lookup(&config, 1, "exit4").is_some());
        assert!(pool.lookup(&config, 2, "exit4").is_none());
        let mut other = config.clone();
        other.post_quantum.require_hybrid_key_exchange = true;
        assert!(pool.lookup(&other, 1, "exit4").is_none());
        assert!(XhttpPool::default().lookup(&config, 1, "exit4").is_none());
        tokio::task::yield_now().await;
        tokio::time::advance(MAX_AGE).await;
        tokio::task::yield_now().await;
        assert!(pool.lookup(&config, 1, "exit4").is_none());
        assert!(pool.0.lock().unwrap().is_empty());
    }

    #[test]
    fn random_fingerprint_reuses_a_supported_browser_profile() {
        let selected = tls_fingerprint("random").expect("select fingerprint");
        assert_eq!(
            tls_fingerprint("random").expect("reuse fingerprint"),
            selected
        );
        assert!(tls_fingerprint("randomized").is_err());
    }

    #[tokio::test]
    async fn vision_udp443_and_disabled_associations_fail_before_dialing() {
        let mut config = config_no_tls();
        config.flow = Some("xtls-rprx-vision".into());
        assert!(matches!(
            connect_vless_udp(&config, target()).await,
            Err(OutboundError::Unsupported(reason)) if reason.contains("port 443")
        ));
        config.udp_mode = VlessUdpMode::Disabled;
        assert!(!config.supports_udp_association());
        assert!(matches!(
            connect_vless_udp(&config, target()).await,
            Err(OutboundError::Unsupported(reason)) if reason.contains("disabled")
        ));
    }

    #[test]
    fn pinning_a_socket_preserves_its_application_authority() {
        let mut config = config_no_tls();
        config.server = "transport.example.test".to_string();
        config.port = 443;
        config.xhttp = Some(XhttpSettings::default());
        let address: SocketAddr = "[2001:db8::10]:8443".parse().expect("socket address");
        config.pin_server(address);

        let xhttp = config.xhttp.as_ref().expect("HTTP settings");
        assert_eq!(config.server, "2001:db8::10");
        assert_eq!(config.port, 8443);
        assert_eq!(
            xhttp_authority(&config, xhttp.host.as_deref()),
            "transport.example.test"
        );

        let mut config = config_no_tls();
        config.xhttp = Some(XhttpSettings {
            host: Some("explicit.example.test".to_string()),
            ..XhttpSettings::default()
        });
        config.tls = Some(TlsClientSettings::new(
            "tls.example.test".to_string(),
            None,
            None,
        ));
        config.pin_server(address);
        let xhttp = config.xhttp.as_ref().expect("HTTP settings");
        assert_eq!(
            xhttp_authority(&config, xhttp.host.as_deref()),
            "explicit.example.test"
        );
        assert_eq!(
            config.tls.as_ref().expect("TLS settings").server_name,
            "tls.example.test"
        );
    }

    #[test]
    fn uuid_parses_compact_and_hyphenated_and_refuses_bad_input() {
        let hyphenated = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").expect("uuid");
        assert_eq!(
            hyphenated,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert_eq!(
            parse_uuid("00112233445566778899AABBCCDDEEFF").expect("compact"),
            hyphenated
        );
        for bad in ["", "zz", "00112233-4455-6677-8899-aabbccddee", "not-a-uuid"] {
            assert!(matches!(parse_uuid(bad), Err(OutboundError::InvalidUuid)));
        }
    }

    #[tokio::test]
    async fn unsupported_outbound_settings_fail_before_dialing() {
        let mut config = config_no_tls();
        config.flow = Some("xtls-rprx-direct".to_string());
        assert!(matches!(
            connect_vless_outbound(&config, target()).await,
            Err(OutboundError::Unsupported(_))
        ));
        let mut config = config_no_tls();
        config.flow = Some("xtls-rprx-vision".to_string());
        config.xhttp = Some(XhttpSettings::default());
        assert!(matches!(
            connect_vless_outbound(&config, target()).await,
            Err(OutboundError::Unsupported(_))
        ));
        let mut config = config_no_tls();
        config.encryption = Some("mlkem768x25519plus".to_string());
        assert!(matches!(
            connect_vless_outbound(&config, target()).await,
            Err(OutboundError::Unsupported(_))
        ));
        let mut config = config_no_tls();
        config.xhttp = Some(XhttpSettings {
            mode: Some("packet-up".to_string()),
            ..XhttpSettings::default()
        });
        assert!(matches!(
            connect_vless_outbound(&config, target()).await,
            Err(OutboundError::Unsupported(_))
        ));
        let mut config = config_no_tls();
        config.tls = Some(TlsClientSettings::new(
            "example.com".to_string(),
            Some("chrome".to_string()),
            None,
        ));
        assert!(matches!(
            connect_vless_outbound(&config, target()).await,
            Err(OutboundError::Unsupported(_))
        ));
        assert!(matches!(
            resolve_server(&config_no_tls()).await,
            Err(OutboundError::InvalidConfig(_))
        ));
        let mut bad_uuid = config_no_tls();
        bad_uuid.uuid = "bad".to_string();
        assert!(matches!(
            connect_vless_outbound(&bad_uuid, target()).await,
            Err(OutboundError::InvalidUuid)
        ));
    }

    #[tokio::test]
    async fn ordinary_profile_reuses_one_verified_transport_for_distinct_targets() {
        exercise_profile_reuse(false).await;
    }

    #[tokio::test]
    async fn ordinary_profile_opens_another_transport_when_peer_is_full() {
        exercise_profile_reuse(true).await;
    }

    async fn exercise_profile_reuse(single_stream: bool) {
        use crate::netstack::{FlowDialer, ProfileDialer};
        use ordonnanz_core::crypto::{HashAlgorithm, hash};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let certificate =
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der");
        let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
        let mut server = rustls::ServerConfig::builder_with_provider(
            ordonnanz_transport::rustls_provider::hybrid_provider(true),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config_no_tls();
        config.port = listener.local_addr().unwrap().port();
        let mut tls = TlsClientSettings::new("localhost".into(), None, None);
        tls.certificate_sha256 = Some(hash(HashAlgorithm::Sha256, certificate).try_into().unwrap());
        tls.require_hybrid_key_exchange = true;
        config.tls = Some(tls);
        config.xhttp = Some(XhttpSettings {
            mode: Some("stream-one".into()),
            ..Default::default()
        });
        let dialer = ProfileDialer::new(config);
        let peer = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            for _ in 0..if single_stream { 2 } else { 1 } {
                let (socket, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                connections.spawn(async move {
                    let tls = acceptor.accept(socket).await.unwrap();
                    let mut builder = h2::server::Builder::new();
                    if single_stream {
                        builder.max_concurrent_streams(1);
                    }
                    let mut session = builder.handshake::<_, bytes::Bytes>(tls).await.unwrap();
                    while let Some(Ok((request, mut respond))) = session.accept().await {
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let mut bytes = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                bytes.extend_from_slice(&chunk);
                                if let Ok((header, _)) = Request::decode(&bytes) {
                                    let mut reply = Response {
                                        version: header.version,
                                        addons: Addons::none(),
                                    }
                                    .encode()
                                    .unwrap();
                                    reply.extend_from_slice(
                                        &header.target.unwrap().port.to_be_bytes(),
                                    );
                                    let mut stream = respond
                                        .send_response(http::Response::new(()), false)
                                        .unwrap();
                                    stream.send_data(reply.into(), false).unwrap();
                                    // Leave the stream open while the other destination connects.
                                    while let Some(Ok(_)) = body.data().await {}
                                    break;
                                }
                            }
                        });
                    }
                });
            }
            // No further transport can connect after the expected handshakes.
            drop(listener);
            while let Some(result) = connections.join_next().await {
                result.unwrap();
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut first = dialer.dial(target()).await.unwrap();
            if single_stream {
                // Receipt of data proves the server settings have arrived.
                assert_eq!(first.read_u16().await.unwrap(), 443);
            }
            let mut second = dialer
                .clone()
                .dial(Target::new(Host::Domain("another.example".into()), 8443))
                .await
                .unwrap();
            if single_stream {
                assert_eq!(second.read_u16().await.unwrap(), 8443);
                drop(first);
            } else {
                assert_eq!(first.read_u16().await.unwrap(), 443);
                drop(first);
                assert_eq!(second.read_u16().await.unwrap(), 8443);
            }
        })
        .await
        .unwrap();
        peer.abort();
    }

    #[tokio::test]
    async fn fresh_https_renews_even_when_a_ticket_is_available() {
        use ordonnanz_transport::rustls_provider::hybrid_provider;
        use rustls::HandshakeKind;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let cert = CertificateDer::from(
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der").to_vec(),
        );
        let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
        let mut roots = rustls::RootCertStore::empty();
        let ca = include_bytes!("../../../tests/fixtures/transports/quic/ca.cert.der");
        roots.add(CertificateDer::from(ca.to_vec())).unwrap();
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(hybrid_provider(true))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server = rustls::ServerConfig::builder_with_provider(hybrid_provider(true))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        // Process tickets by reading a byte of application data on each round.
        for (renew, expected) in [
            (false, HandshakeKind::Full),
            (false, HandshakeKind::Resumed),
            (true, HandshakeKind::Full),
        ] {
            let (local, remote) = duplex(32768);
            let config = if renew {
                without_resumption(client.clone())
            } else {
                client.clone()
            };
            let peer = async {
                let mut stream = acceptor.accept(remote).await.unwrap();
                stream.write_all(&[1]).await.unwrap();
                stream.flush().await.unwrap();
                stream.get_ref().1.handshake_kind()
            };
            let request = async {
                let (mut stream, _) =
                    verified_handshake(Box::new(local), "localhost", false, config)
                        .await
                        .unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 1);
            };
            let (kind, ()) = tokio::join!(peer, request);
            assert_eq!(kind, Some(expected));
        }
        let (local, remote) = duplex(32768);
        let (_, reply) = tokio::join!(
            acceptor.accept(remote),
            verified_handshake(
                Box::new(local),
                "wrong.invalid",
                true,
                without_resumption(client)
            )
        );
        assert!(reply.is_err());
    }

    #[tokio::test]
    async fn pinned_tls_dials_vless_and_uses_the_profile_key_exchange_policy() {
        use ordonnanz_core::crypto::{HashAlgorithm, hash};
        use ordonnanz_transport::rustls_provider::hybrid_provider;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let certificate =
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der");
        let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
        let pin: [u8; 32] = hash(HashAlgorithm::Sha256, certificate)
            .try_into()
            .expect("SHA-256 length");
        for (require, peer_hybrid, configured_pin, expected) in [
            (true, true, pin, Some(TlsKeyExchange::X25519MlKem768)),
            (false, false, pin, Some(TlsKeyExchange::X25519)),
            (true, false, pin, None),
            (false, true, [0; 32], None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback server");
            let port = listener.local_addr().expect("server address").port();
            let mut provider = hybrid_provider(true);
            if !peer_hybrid {
                #[allow(deprecated)]
                let mut classical = rustls::crypto::ring::default_provider();
                classical
                    .kx_groups
                    .retain(|group| group.name() == rustls::NamedGroup::X25519);
                provider = Arc::new(classical);
            }
            let server_config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(certificate.to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .expect("fixture certificate");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("TCP accepted");
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return false;
                };
                let mut bytes = Vec::new();
                let mut buffer = [0; 256];
                while bytes.len() < 512 {
                    let read = stream.read(&mut buffer).await.expect("VLESS request");
                    if read == 0 {
                        return false;
                    }
                    bytes.extend_from_slice(&buffer[..read]);
                    if let Ok((request, _)) = Request::decode(&bytes) {
                        assert_eq!(request.command, Command::Tcp);
                        return true;
                    }
                }
                panic!("VLESS test request exceeded the fixture bound");
            });
            let mut config = config_no_tls();
            config.port = port;
            let mut settings = TlsClientSettings::new("localhost".into(), None, None);
            settings.certificate_sha256 = Some(configured_pin);
            settings.require_hybrid_key_exchange = require;
            config.tls = Some(settings.clone());
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                connect_vless_outbound(&config, target()),
            )
            .await
            .expect("client completed");
            assert_eq!(result.is_ok(), expected.is_some());
            assert_eq!(
                settings.latest_negotiation().map(|info| info.key_exchange),
                expected
            );
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(5), server)
                    .await
                    .expect("server completed")
                    .expect("server task"),
                expected.is_some(),
            );
        }
    }

    #[tokio::test]
    async fn vless_udp_association_frames_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = Vec::new();
            let mut temp = [0_u8; 512];
            let (request, consumed) = loop {
                let n = stream.read(&mut temp).await.expect("read header");
                assert!(n > 0);
                buffer.extend_from_slice(&temp[..n]);
                if let Ok((request, consumed)) = Request::decode(&buffer) {
                    break (request, consumed);
                }
            };
            assert_eq!(request.command, Command::Udp);
            let response = Response {
                version: request.version,
                addons: Addons::none(),
            }
            .encode()
            .expect("response encodes");
            stream.write_all(&response).await.expect("write response");
            let mut pending = buffer[consumed..].to_vec();
            let mut temp = [0_u8; 64];
            loop {
                if pending.len() >= 2 {
                    let length = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
                    if pending.len() >= 2 + length {
                        let payload = pending[2..2 + length].to_vec();
                        assert_eq!(payload, b"ping");
                        break;
                    }
                }
                let n = stream.read(&mut temp).await.expect("read datagram");
                assert!(n > 0);
                pending.extend_from_slice(&temp[..n]);
            }
            stream
                .write_all(&encode_udp_datagram(b"reply").expect("frame reply"))
                .await
                .expect("write reply");
        });
        let mut config = config_no_tls();
        config.server = "127.0.0.1".to_string();
        config.port = address.port();
        let mut client = connect_vless_udp(&config, target())
            .await
            .expect("udp association");
        client.send(b"ping").await.expect("send datagram");
        assert_eq!(client.recv().await.expect("recv datagram"), b"reply");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn vision_udp_opens_one_mux_session_and_delivers_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("address").port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut header = vec![0; 18];
                stream.read_exact(&mut header).await.expect("VLESS prefix");
                header.resize(19 + usize::from(header[17]), 0);
                stream
                    .read_exact(&mut header[18..])
                    .await
                    .expect("VLESS addons and command");
                let (request, _) = Request::decode(&header).expect("Mux request");
                assert_eq!(request.command, Command::Mux);
                assert_eq!(request.addons.flow.as_deref(), Some("xtls-rprx-vision"));
                assert!(request.target.is_none());
                stream.write_all(&[0, 0]).await.expect("VLESS response");
                let mut vision = VisionStream::new(stream, request.user_id);

                // New for 127.0.0.1:19302, then Keep on the same association.
                let mut first = [0; 20];
                vision.read_exact(&mut first).await.expect("new packet");
                assert_eq!(
                    &first,
                    b"\x00\x0c\x00\x00\x01\x01\x02\x4b\x66\x01\x7f\x00\x00\x01\x00\x04ping"
                );
                let mut second = [0; 12];
                vision.read_exact(&mut second).await.expect("keep packet");
                assert_eq!(&second, b"\x00\x04\x00\x00\x02\x01\x00\x04pong");
                vision
                    .write_all(b"\x00\x04\x00\x00\x04\x00\x00\x04\x00\x00\x02\x01\x00\x05reply")
                    .await
                    .expect("keepalive and reply");
                vision.flush().await.expect("flush reply");
            });
            let mut config = config_no_tls();
            config.port = port;
            config.flow = Some("xtls-rprx-vision".into());
            let target = Target::new(Host::Ipv4(std::net::Ipv4Addr::LOCALHOST), 19_302);
            let client = connect_vless_udp(&config, target)
                .await
                .expect("Vision UDP association");
            let (mut writer, mut reader) = client.into_halves();
            writer.send(b"ping").await.expect("first datagram");
            writer.send(b"pong").await.expect("second datagram");
            assert_eq!(reader.recv().await.expect("UDP reply"), b"reply");
            server.await.expect("server");
        })
        .await
        .expect("Vision UDP round-trip timed out");
    }

    #[tokio::test]
    async fn vless_udp_halves_frame_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut pending = Vec::new();
            let mut temp = [0_u8; 512];
            let (request, consumed) = loop {
                let read = stream.read(&mut temp).await.expect("read header");
                assert!(read > 0);
                pending.extend_from_slice(&temp[..read]);
                if let Ok((request, consumed)) = Request::decode(&pending) {
                    break (request, consumed);
                }
            };
            assert_eq!(request.command, Command::Udp);
            let response = Response {
                version: request.version,
                addons: Addons::none(),
            }
            .encode()
            .expect("response encodes");
            stream.write_all(&response).await.expect("write response");
            pending.drain(..consumed);
            let payload = loop {
                if pending.len() >= 2 {
                    let length = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
                    if pending.len() >= 2 + length {
                        break pending[2..2 + length].to_vec();
                    }
                }
                let read = stream.read(&mut temp).await.expect("read datagram");
                assert!(read > 0);
                pending.extend_from_slice(&temp[..read]);
            };
            assert_eq!(payload, b"split");
            stream
                .write_all(&encode_udp_datagram(b"split-reply").expect("frame reply"))
                .await
                .expect("write reply");
        });
        let mut config = config_no_tls();
        config.server = "127.0.0.1".to_string();
        config.port = address.port();
        let client = connect_vless_udp(&config, target())
            .await
            .expect("udp association");
        let (mut writer, mut reader) = client.into_halves();
        writer.send(b"split").await.expect("send via half");
        assert_eq!(reader.recv().await.expect("recv via half"), b"split-reply");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn xhttp_stream_one_round_trips_chunked_upload_shutdown_and_download() {
        let (client, mut server) = duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut head = Vec::new();
            let mut temp = [0_u8; 256];
            loop {
                let n = server.read(&mut temp).await.expect("read head");
                assert!(n > 0);
                head.extend_from_slice(&temp[..n]);
                if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                    let head_text = String::from_utf8(head[..position].to_vec()).expect("utf8");
                    assert!(head_text.starts_with("POST / HTTP/1.1\r\n"));
                    assert!(head_text.contains("Content-Type: application/grpc\r\n"));
                    assert!(head_text.contains("x_padding="));
                    let mut remainder = head.split_off(position + 4);
                    let mut decoder = ChunkedDecoder::new();
                    let mut body = decoder.push(&remainder).expect("chunks");
                    while !decoder.is_finished() {
                        let n = server.read(&mut temp).await.expect("read body");
                        if n == 0 {
                            break;
                        }
                        remainder.clear();
                        remainder.extend_from_slice(&temp[..n]);
                        body.extend_from_slice(&decoder.push(&remainder).expect("chunks"));
                    }
                    assert_eq!(body, b"upload payload");
                    server
                        .write_all(
                            stream_one_response_head(None, 100)
                                .expect("head")
                                .as_slice(),
                        )
                        .await
                        .expect("write response head");
                    server
                        .write_all(&encode_chunk(b"download "))
                        .await
                        .expect("chunk 1");
                    server
                        .write_all(&encode_chunk(b"payload"))
                        .await
                        .expect("chunk 2");
                    server
                        .write_all(encode_last_chunk())
                        .await
                        .expect("last chunk");
                    return;
                }
            }
        });
        let xhttp = XhttpConfig::from_settings(Some("/"), Some("stream-one"), Some("100-1000"))
            .expect("xhttp config");
        let mut stream = XhttpStream::open(client, &xhttp, "http", "127.0.0.1:80", 120)
            .await
            .expect("open xhttp");
        stream.write_all(b"upload payload").await.expect("upload");
        stream.shutdown().await.expect("upload half-close");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("download");
        assert_eq!(response, b"download payload");
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_rejects_non_200_response_and_truncated_body() {
        let (client, mut server) = duplex(8 * 1024);
        let task = tokio::spawn(async move {
            let mut buffer = [0_u8; 2048];
            let _ = server.read(&mut buffer).await.expect("read request");
            server
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write response");
        });
        let xhttp = XhttpConfig::from_settings(Some("/"), Some("stream-one"), None).expect("xhttp");
        let mut stream = XhttpStream::open(client, &xhttp, "http", "127.0.0.1:80", 100)
            .await
            .expect("open");
        let mut response = Vec::new();
        let error = stream
            .read_to_end(&mut response)
            .await
            .expect_err("403 fails");
        assert!(error.to_string().contains("HTTP status 403"));
        task.await.expect("task");
    }

    async fn read_vless_request_from_tcp(stream: &mut tokio::net::TcpStream) -> (Request, Vec<u8>) {
        let mut buffer = Vec::new();
        let mut temp = [0_u8; 512];
        loop {
            let n = stream.read(&mut temp).await.expect("read request");
            assert!(n > 0, "client closed before VLESS header");
            buffer.extend_from_slice(&temp[..n]);
            if let Ok((request, consumed)) = Request::decode(&buffer) {
                let payload = buffer[consumed..].to_vec();
                return (request, payload);
            }
        }
    }

    #[tokio::test]
    async fn raw_vless_connect_writes_header_and_reads_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let (request, mut payload) = read_vless_request_from_tcp(&mut stream).await;
            assert_eq!(request.command, Command::Tcp);
            assert_eq!(
                request.target,
                Some(Target::new(Host::Domain("canary.example".to_string()), 443))
            );
            assert_eq!(
                request.user_id,
                parse_uuid("00112233-4455-6677-8899-aabbccddeeff").expect("uuid")
            );
            // The reference server flushes the VLESS response header together with the
            // first response payload, which only arrives after the client sends its own data.
            let mut temp = [0_u8; 64];
            while payload.len() < 4 {
                let n = stream.read(&mut temp).await.expect("read payload");
                assert!(n > 0, "client closed before payload");
                payload.extend_from_slice(&temp[..n]);
            }
            let response = Response {
                version: request.version,
                addons: Addons::none(),
            };
            stream
                .write_all(&response.encode().expect("encode"))
                .await
                .expect("write response");
            stream.write_all(b"echo:").await.expect("write prefix");
            stream
                .write_all(&payload[..4])
                .await
                .expect("write payload");
            stream.flush().await.expect("flush");
        });
        let mut config = config_no_tls();
        config.port = port;
        let mut stream = connect_vless_outbound(&config, target())
            .await
            .expect("connect raw vless");
        stream.write_all(b"ping").await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut response = vec![0_u8; 9];
        stream
            .read_exact(&mut response)
            .await
            .expect("read response");
        assert_eq!(&response, b"echo:ping");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn vision_vless_connect_frames_payload_and_decodes_vision_response() {
        use ordonnanz_protocols::vision::VisionBlock;
        use ordonnanz_protocols::vision::VisionCommand;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let (request, mut payload) = read_vless_request_from_tcp(&mut stream).await;
            assert_eq!(request.command, Command::Tcp);
            assert_eq!(request.addons.flow.as_deref(), Some("xtls-rprx-vision"));
            let user_id = request.user_id;
            let mut decoder = VisionDecoder::new(user_id);
            let mut content = Vec::new();
            let mut temp = [0_u8; 512];
            loop {
                if !payload.is_empty() {
                    let decoded = decoder.feed(&payload).expect("decode vision chunk");
                    content.extend_from_slice(&decoded.content);
                    payload.clear();
                    if content.len() >= 5 {
                        break;
                    }
                }
                let n = stream.read(&mut temp).await.expect("read payload");
                assert!(n > 0, "client closed before Vision payload");
                payload.extend_from_slice(&temp[..n]);
            }
            assert_eq!(&content[..5], b"hello");
            let response = Response {
                version: request.version,
                addons: Addons::none(),
            };
            stream
                .write_all(&response.encode().expect("encode response"))
                .await
                .expect("write response header");
            let block = VisionBlock {
                command: VisionCommand::Continue,
                content: b"world".to_vec(),
                padding_len: 0,
            };
            stream
                .write_all(&block.encode(Some(&user_id)).expect("encode block"))
                .await
                .expect("write vision block");
            stream.flush().await.expect("flush");
        });
        let mut config = config_no_tls();
        config.port = port;
        config.flow = Some("xtls-rprx-vision".to_string());
        let mut stream = connect_vless_outbound(&config, target())
            .await
            .expect("connect vision vless");
        stream.write_all(b"hello").await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut response = vec![0_u8; 5];
        stream
            .read_exact(&mut response)
            .await
            .expect("read vision response");
        assert_eq!(&response, b"world");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_vless_connect_round_trips_and_keeps_tls_style_half_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = Vec::new();
            let mut temp = [0_u8; 512];
            let mut decoder = ChunkedDecoder::new();
            let mut body = Vec::new();
            loop {
                let n = stream.read(&mut temp).await.expect("read");
                assert!(n > 0);
                buffer.extend_from_slice(&temp[..n]);
                if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                    let head = String::from_utf8(buffer[..position].to_vec()).expect("utf8");
                    assert!(head.starts_with("POST / HTTP/1.1\r\n"));
                    let remainder = buffer.split_off(position + 4);
                    body.extend_from_slice(&decoder.push(&remainder).expect("chunks"));
                    break;
                }
            }
            let (request, consumed) = loop {
                if let Ok((request, consumed)) = Request::decode(&body) {
                    break (request, consumed);
                }
                let n = stream.read(&mut temp).await.expect("read");
                assert!(n > 0);
                body.extend_from_slice(&decoder.push(&temp[..n]).expect("chunks"));
            };
            assert_eq!(request.command, Command::Tcp);
            assert_eq!(
                request.target,
                Some(Target::new(Host::Domain("canary.example".to_string()), 443))
            );
            let response = Response {
                version: request.version,
                addons: Addons::none(),
            };
            stream
                .write_all(
                    stream_one_response_head(None, 100)
                        .expect("head")
                        .as_slice(),
                )
                .await
                .expect("head");
            let response_header = response.encode().expect("response");
            stream
                .write_all(&encode_chunk(&response_header))
                .await
                .expect("response header");
            stream.flush().await.expect("flush");
            let mut payload = body.split_off(consumed);
            while !decoder.is_finished() {
                let n = stream.read(&mut temp).await.expect("read");
                assert!(n > 0);
                payload.extend_from_slice(&decoder.push(&temp[..n]).expect("chunks"));
            }
            assert_eq!(payload, b"hello");
            stream
                .write_all(&encode_chunk(b"world"))
                .await
                .expect("payload chunk");
            stream.write_all(encode_last_chunk()).await.expect("last");
            stream.flush().await.expect("flush");
        });
        let mut config = config_no_tls();
        config.port = port;
        config.xhttp = Some(XhttpSettings {
            path: Some("/".to_string()),
            mode: Some("stream-one".to_string()),
            x_padding_bytes: Some("100-1000".to_string()),
            host: None,
        });
        let mut stream = connect_vless_outbound(&config, target())
            .await
            .expect("connect xhttp vless");
        stream.write_all(b"hello").await.expect("write");
        stream.shutdown().await.expect("half-close");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"world");
        server.await.expect("server task");
    }
}
