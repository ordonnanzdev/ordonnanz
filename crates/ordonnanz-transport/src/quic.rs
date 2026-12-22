//! QUIC transport (T-06) wrapping `quinn` with an explicit fail-closed 0-RTT policy,
//! stream/datagram plumbing and documented migration assumptions.
//!
//! Invariants:
//! - TLS 1.3 is mandatory. The rustls provider offers X25519MLKEM768 by default
//!   and preserves classical fallback unless the profile requires hybrid key exchange.
//! - 0-RTT is never used implicitly: [`ZeroRttPolicy::Disabled`] disables early data,
//!   [`ZeroRttPolicy::Opportunistic`] only sends early data when a resumption ticket is
//!   available and falls back to a full handshake, and [`ZeroRttPolicy::Required`] fails
//!   closed when early data cannot be attempted or is rejected by the server.
//! - `max_idle_timeout` is always explicit; datagrams are bounded by the configured
//!   receive buffer; streams are bounded by concurrency limits.
//! - Connection migration: a client that rebinds its local UDP address keeps the same
//!   connection ID and path validation state; servers reject peer address changes unless
//!   [`QuicConfig::allow_migration`] is enabled, and migrations never carry 0-RTT replayable
//!   application data on their own.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::{
    ClientConfig, Connection, Endpoint, IdleTimeout, ServerConfig, TransportConfig, VarInt,
    ZeroRttAccepted,
};
pub use quinn::{RecvStream, SendStream};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

mod negotiation;

use crate::rustls_provider::hybrid_provider;

/// Metadata from the rustls handshake on an Ordonnanz QUIC connection.
#[derive(Debug)]
pub struct QuicHandshakeData {
    /// Application protocol negotiated with the peer.
    pub protocol: Option<Vec<u8>>,
    /// The client-provided server name, available on the server side.
    pub server_name: Option<String>,
    /// Group from the authenticated ServerHello, once the handshake completes.
    pub key_exchange_group: Option<rustls::NamedGroup>,
}

/// Explicit 0-RTT policy for a QUIC client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroRttPolicy {
    /// Never send early data; always wait for the full handshake.
    Disabled,
    /// Send early data only when a resumption ticket allows it; otherwise fall back to the
    /// full handshake. The caller must only send idempotent data before the handshake
    /// completes.
    Opportunistic,
    /// Require early data to be attempted and accepted; fail closed otherwise.
    Required,
}

/// QUIC endpoint and connection settings.
#[derive(Debug, Clone)]
pub struct QuicConfig {
    /// ALPN protocol identifiers offered/required by both peers.
    pub alpn: Vec<Vec<u8>>,
    /// Explicit idle timeout, in `1ms..=600s`.
    pub max_idle_timeout: Duration,
    /// Optional keepalive interval; must be positive and shorter than the idle timeout.
    pub keep_alive_interval: Option<Duration>,
    /// Maximum concurrently open bidirectional streams (at least 1).
    pub max_concurrent_bidi_streams: u32,
    /// Maximum concurrently open unidirectional streams (at least 1).
    pub max_concurrent_uni_streams: u32,
    /// Enable QUIC unreliable datagrams with this receive buffer size in bytes.
    pub enable_datagrams: bool,
    /// Datagram receive buffer size when datagrams are enabled.
    pub datagram_receive_buffer_size: usize,
    /// Initial path MTU in bytes (QUIC minimum is 1200).
    pub initial_mtu: u16,
    /// 0-RTT early-data policy.
    pub zero_rtt: ZeroRttPolicy,
    /// Require X25519MLKEM768 before exposing the connection to the caller.
    pub require_hybrid_key_exchange: bool,
    /// Whether a server accepts active connection migration (peer address changes).
    pub allow_migration: bool,
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            alpn: vec![b"ordonnanz".to_vec()],
            max_idle_timeout: Duration::from_secs(60),
            keep_alive_interval: Some(Duration::from_secs(25)),
            max_concurrent_bidi_streams: 256,
            max_concurrent_uni_streams: 256,
            enable_datagrams: true,
            datagram_receive_buffer_size: 1 << 20,
            initial_mtu: 1200,
            zero_rtt: ZeroRttPolicy::Disabled,
            require_hybrid_key_exchange: false,
            allow_migration: false,
        }
    }
}

impl QuicConfig {
    /// Validate every setting before it reaches `quinn`.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Config`] naming the invalid field.
    pub fn validate(&self) -> Result<(), QuicError> {
        if self.require_hybrid_key_exchange && self.zero_rtt != ZeroRttPolicy::Disabled {
            return Err(QuicError::Config(
                "0-RTT must be disabled when hybrid key exchange is required".into(),
            ));
        }
        if self.alpn.is_empty()
            || self
                .alpn
                .iter()
                .any(|value| value.is_empty() || value.len() > 255)
        {
            return Err(QuicError::Config(
                "alpn must contain 1..=255-byte protocol identifiers".to_string(),
            ));
        }
        let idle = self.max_idle_timeout;
        if idle < Duration::from_millis(1) || idle > Duration::from_secs(600) {
            return Err(QuicError::Config(
                "max_idle_timeout must be within 1ms..=600s".to_string(),
            ));
        }
        if let Some(interval) = self.keep_alive_interval {
            if interval.is_zero() || interval >= idle {
                return Err(QuicError::Config(
                    "keep_alive_interval must be positive and shorter than max_idle_timeout"
                        .to_string(),
                ));
            }
        }
        if self.max_concurrent_bidi_streams == 0 || self.max_concurrent_uni_streams == 0 {
            return Err(QuicError::Config(
                "stream concurrency limits must be at least 1".to_string(),
            ));
        }
        if self.enable_datagrams && self.datagram_receive_buffer_size == 0 {
            return Err(QuicError::Config(
                "datagram_receive_buffer_size must be positive when datagrams are enabled"
                    .to_string(),
            ));
        }
        if !(1200..=65_527).contains(&self.initial_mtu) {
            return Err(QuicError::Config(
                "initial_mtu must be within 1200..=65527".to_string(),
            ));
        }
        Ok(())
    }
}

/// Errors from building or running a QUIC transport.
#[derive(Debug, thiserror::Error)]
pub enum QuicError {
    /// Invalid configuration.
    #[error("QUIC configuration error: {0}")]
    Config(String),
    /// Socket bind, send or receive failure.
    #[error("QUIC I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Connection attempt rejected.
    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),
    /// Connection closed or failed.
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    /// Stream was closed.
    #[error("QUIC stream closed: {0}")]
    ClosedStream(#[from] quinn::ClosedStream),
    /// Write failed.
    #[error("QUIC write error: {0}")]
    Write(#[from] quinn::WriteError),
    /// Read failed.
    #[error("QUIC read error: {0}")]
    Read(#[from] quinn::ReadError),
    /// Read-to-end failed.
    #[error("QUIC read-to-end error: {0}")]
    ReadToEnd(#[from] quinn::ReadToEndError),
    /// Datagram send failed.
    #[error("QUIC datagram error: {0}")]
    Datagram(String),
    /// 0-RTT policy refused to proceed.
    #[error("0-RTT policy: {0}")]
    ZeroRtt(String),
    /// The handshake failed with hybrid key exchange required by policy.
    #[error("QUIC handshake failed while hybrid key exchange is required: {0}")]
    RequiredHybrid(quinn::ConnectionError),
    /// Strict policy did not observe a verified hybrid exchange.
    #[error("QUIC connection did not verify the required hybrid key exchange")]
    UnverifiedHybrid,
}

impl From<quinn::SendDatagramError> for QuicError {
    fn from(error: quinn::SendDatagramError) -> Self {
        Self::Datagram(error.to_string())
    }
}

#[cfg(test)]
#[allow(deprecated)] // Exercise interoperability with the previous classical defaults.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_transport_config(settings: &QuicConfig) -> Result<Arc<TransportConfig>, QuicError> {
    let idle = IdleTimeout::try_from(settings.max_idle_timeout)
        .map_err(|error| QuicError::Config(format!("invalid idle timeout: {error}")))?;
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(settings.keep_alive_interval);
    transport.max_concurrent_bidi_streams(VarInt::from_u32(settings.max_concurrent_bidi_streams));
    transport.max_concurrent_uni_streams(VarInt::from_u32(settings.max_concurrent_uni_streams));
    transport.datagram_receive_buffer_size(if settings.enable_datagrams {
        Some(settings.datagram_receive_buffer_size)
    } else {
        None
    });
    transport.initial_mtu(settings.initial_mtu);
    Ok(Arc::new(transport))
}

/// Build a QUIC client configuration trusting exactly the supplied DER root certificates.
///
/// # Errors
///
/// Returns [`QuicError::Config`] for an invalid config, empty trust store or a certificate
/// that `rustls` cannot use as a trust anchor.
pub fn build_client_config(
    root_certificates: &[Vec<u8>],
    settings: &QuicConfig,
) -> Result<ClientConfig, QuicError> {
    build_client_config_with_provider(
        root_certificates,
        settings,
        hybrid_provider(settings.require_hybrid_key_exchange),
    )
}

fn build_client_config_with_provider(
    root_certificates: &[Vec<u8>],
    settings: &QuicConfig,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<ClientConfig, QuicError> {
    settings.validate()?;
    if root_certificates.is_empty() {
        return Err(QuicError::Config(
            "at least one root certificate is required".to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for certificate in root_certificates {
        roots
            .add(CertificateDer::from(certificate.clone()))
            .map_err(|error| QuicError::Config(format!("invalid root certificate: {error}")))?;
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| QuicError::Config(format!("TLS 1.3 unavailable: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = settings.alpn.clone();
    tls.enable_early_data = settings.zero_rtt != ZeroRttPolicy::Disabled;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| QuicError::Config(format!("QUIC TLS config: {error}")))?;
    let mut config = ClientConfig::new(Arc::new(negotiation::Client(Arc::new(crypto))));
    config.transport_config(build_transport_config(settings)?);
    Ok(config)
}

/// Build a QUIC server configuration from a DER certificate chain and PKCS#8 private key.
///
/// # Errors
///
/// Returns [`QuicError::Config`] for an invalid config or certificate/key pair.
pub fn build_server_config(
    certificate_chain: &[Vec<u8>],
    private_key_pkcs8: &[u8],
    settings: &QuicConfig,
) -> Result<ServerConfig, QuicError> {
    build_server_config_with_provider(
        certificate_chain,
        private_key_pkcs8,
        settings,
        hybrid_provider(settings.require_hybrid_key_exchange),
    )
}

fn build_server_config_with_provider(
    certificate_chain: &[Vec<u8>],
    private_key_pkcs8: &[u8],
    settings: &QuicConfig,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<ServerConfig, QuicError> {
    settings.validate()?;
    if certificate_chain.is_empty() || private_key_pkcs8.is_empty() {
        return Err(QuicError::Config(
            "certificate chain and private key are required".to_string(),
        ));
    }
    let certificates: Vec<CertificateDer<'static>> = certificate_chain
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_pkcs8.to_vec()));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| QuicError::Config(format!("TLS 1.3 unavailable: {error}")))?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| QuicError::Config(format!("invalid certificate/key: {error}")))?;
    tls.alpn_protocols = settings.alpn.clone();
    tls.max_early_data_size = if settings.zero_rtt == ZeroRttPolicy::Disabled {
        0
    } else {
        u32::MAX
    };
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| QuicError::Config(format!("QUIC TLS server config: {error}")))?;
    let mut config = ServerConfig::with_crypto(Arc::new(negotiation::Server(Arc::new(crypto))));
    config.transport_config(build_transport_config(settings)?);
    config.migration(settings.allow_migration);
    Ok(config)
}

/// Bound client endpoint that creates QUIC sessions with one settings object.
pub struct QuicClient {
    endpoint: Endpoint,
    settings: QuicConfig,
}

impl QuicClient {
    /// Bind a client UDP endpoint on `bind_addr` and trust `root_certificates`.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError`] when the config, trust store or socket bind fails.
    pub fn bind(
        bind_addr: SocketAddr,
        root_certificates: &[Vec<u8>],
        settings: QuicConfig,
    ) -> Result<Self, QuicError> {
        let config = build_client_config(root_certificates, &settings)?;
        let mut endpoint = Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(config);
        Ok(Self { endpoint, settings })
    }

    /// Bind an endpoint to an already prepared UDP socket, including any routing mark.
    ///
    /// # Errors
    /// Returns a config or socket error, or fails if there is no async QUIC runtime.
    pub fn from_socket(
        socket: UdpSocket,
        root_certificates: &[Vec<u8>],
        settings: QuicConfig,
    ) -> Result<Self, QuicError> {
        let client = build_client_config(root_certificates, &settings)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| QuicError::Config("QUIC requires an async runtime".into()))?;
        let mut endpoint = Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)?;
        endpoint.set_default_client_config(client);
        Ok(Self { endpoint, settings })
    }

    /// Local UDP address of the endpoint.
    ///
    /// # Errors
    ///
    /// Returns the socket error from the OS.
    pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// The underlying endpoint, for callers that need event-loop or socket access.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Connect to `addr` presenting `server_name` (SNI), enforcing the configured 0-RTT
    /// policy.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::ZeroRtt`] when [`ZeroRttPolicy::Required`] is configured but
    /// early data cannot be attempted or is rejected, or any handshake/transport error.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<QuicSession, QuicError> {
        let connecting = self.endpoint.connect(addr, server_name)?;
        match self.settings.zero_rtt {
            ZeroRttPolicy::Disabled => {
                let connection = connecting.await.map_err(|error| {
                    if self.settings.require_hybrid_key_exchange {
                        QuicError::RequiredHybrid(error)
                    } else {
                        QuicError::Connection(error)
                    }
                })?;
                let session = QuicSession {
                    connection,
                    zero_rtt: None,
                };
                if self.settings.require_hybrid_key_exchange
                    && session.key_exchange_group() != Some(rustls::NamedGroup::X25519MLKEM768)
                {
                    session
                        .connection
                        .close(VarInt::from_u32(0), b"hybrid exchange required");
                    return Err(QuicError::UnverifiedHybrid);
                }
                Ok(session)
            }
            ZeroRttPolicy::Opportunistic => match connecting.into_0rtt() {
                Ok((connection, accepted)) => Ok(QuicSession {
                    connection,
                    zero_rtt: Some(accepted),
                }),
                Err(connecting) => Ok(QuicSession {
                    connection: connecting.await?,
                    zero_rtt: None,
                }),
            },
            ZeroRttPolicy::Required => match connecting.into_0rtt() {
                Ok((connection, accepted)) => {
                    if accepted.await {
                        Ok(QuicSession {
                            connection,
                            zero_rtt: None,
                        })
                    } else {
                        connection.close(VarInt::from_u32(0), b"0-RTT rejected");
                        Err(QuicError::ZeroRtt("server rejected early data".to_string()))
                    }
                }
                Err(_connecting) => Err(QuicError::ZeroRtt(
                    "no resumable session is available for early data".to_string(),
                )),
            },
        }
    }

    /// Close the endpoint and all connections with error code 0.
    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"closed");
    }
}

/// Active QUIC connection plus stream/datagram plumbing.
pub struct QuicSession {
    connection: Connection,
    zero_rtt: Option<ZeroRttAccepted>,
}

impl QuicSession {
    /// Underlying `quinn` connection.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Return the key exchange selected by the completed, authenticated handshake.
    /// Early-data sessions may return no group until the handshake completes.
    pub fn key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        self.connection
            .handshake_data()?
            .downcast::<QuicHandshakeData>()
            .ok()?
            .key_exchange_group
    }

    /// Whether this session attempted 0-RTT early data.
    pub fn early_data_attempted(&self) -> bool {
        self.zero_rtt.is_some()
    }

    /// Wait for the handshake result of an attempted 0-RTT connection. Returns `true` if the
    /// server accepted early data, `false` for a full handshake or no early-data attempt.
    pub async fn zero_rtt_accepted(&mut self) -> bool {
        match self.zero_rtt.take() {
            Some(accepted) => accepted.await,
            None => false,
        }
    }

    /// Open a bidirectional stream, subject to the negotiated stream limit.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Connection`] when the connection is closed or locally closed.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), QuicError> {
        Ok(self.connection.open_bi().await?)
    }

    /// Accept a peer-opened bidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Connection`] when the connection closes.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), QuicError> {
        Ok(self.connection.accept_bi().await?)
    }

    /// Open a unidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Connection`] when the connection closes.
    pub async fn open_uni(&self) -> Result<SendStream, QuicError> {
        Ok(self.connection.open_uni().await?)
    }

    /// Accept a peer-opened unidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Connection`] when the connection closes.
    pub async fn accept_uni(&self) -> Result<RecvStream, QuicError> {
        Ok(self.connection.accept_uni().await?)
    }

    /// Send one unreliable QUIC datagram.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Datagram`] when the peer did not negotiate datagrams, the
    /// datagram is too large, or the send buffer is full.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), QuicError> {
        self.connection.send_datagram(data).map_err(Into::into)
    }

    /// Receive one unreliable QUIC datagram.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::Connection`] when the connection closes or no datagrams were
    /// negotiated.
    pub async fn read_datagram(&self) -> Result<Bytes, QuicError> {
        Ok(self.connection.read_datagram().await?)
    }

    /// Close the connection with an application error code and reason.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.connection.close(VarInt::from_u32(code), reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    struct TestServer {
        endpoint: Endpoint,
        addr: SocketAddr,
        certificate: Vec<u8>,
    }

    fn test_certificate() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der").to_vec(),
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der").to_vec(),
            include_bytes!("../../../tests/fixtures/transports/quic/ca.cert.der").to_vec(),
        )
    }

    #[tokio::test]
    async fn hybrid_quic_negotiates_with_hybrid_peer_and_refuses_classical_only_peer() {
        let settings = client_settings(ZeroRttPolicy::Disabled);
        let (certificate, key, ca) = test_certificate();
        let provider = crate::rustls_provider::hybrid_provider(true);
        let mut client = Endpoint::client("127.0.0.1:0".parse().expect("client address"))
            .expect("client endpoint");
        client.set_default_client_config(
            build_client_config_with_provider(&[ca], &settings, provider.clone())
                .expect("hybrid client config"),
        );

        for (server_provider, expected_success) in [(provider, true), (crypto_provider(), false)] {
            let server_config = build_server_config_with_provider(
                std::slice::from_ref(&certificate),
                &key,
                &settings,
                server_provider,
            )
            .expect("server config");
            let server = Endpoint::server(
                server_config,
                "127.0.0.1:0".parse().expect("server address"),
            )
            .expect("server endpoint");
            let connecting = client
                .connect(server.local_addr().expect("server address"), "localhost")
                .expect("start handshake");
            let accept = async { server.accept().await.expect("incoming connection").await };
            let (client_result, server_result) =
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(connecting, accept)
                })
                .await
                .expect("handshake completed");
            if expected_success {
                let connection = client_result.expect("hybrid handshake succeeded");
                server_result.expect("server authenticated hybrid handshake");
                let data = connection.handshake_data().expect("handshake metadata");
                let data = data.downcast::<QuicHandshakeData>().expect("TLS metadata");
                assert_eq!(data.protocol.as_deref(), Some(b"echo".as_slice()));
                assert_eq!(
                    data.key_exchange_group,
                    Some(rustls::NamedGroup::X25519MLKEM768)
                );
            } else {
                let Err(quinn::ConnectionError::ConnectionClosed(error)) = client_result else {
                    panic!("classical-only server must close the handshake");
                };
                assert_eq!(u64::from(error.error_code), 0x128); // TLS handshake_failure
                assert!(server_result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn quic_warn_reports_classical_peer_and_require_refuses_it() {
        let warn = client_settings(ZeroRttPolicy::Disabled);
        let require = QuicConfig {
            require_hybrid_key_exchange: true,
            ..warn.clone()
        };
        let (certificate, key, ca) = test_certificate();
        let mut classical_provider = crypto_provider();
        Arc::make_mut(&mut classical_provider)
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519);
        let classical = build_server_config_with_provider(
            std::slice::from_ref(&certificate),
            &key,
            &warn,
            classical_provider,
        )
        .expect("classical configuration");
        let hybrid =
            build_server_config(&[certificate], &key, &warn).expect("hybrid configuration");
        for (settings, config, expected) in [
            (warn, classical.clone(), Some(rustls::NamedGroup::X25519)),
            (require.clone(), classical, None),
            (require, hybrid, Some(rustls::NamedGroup::X25519MLKEM768)),
        ] {
            let bind = "127.0.0.1:0".parse().expect("local address");
            let endpoint = Endpoint::server(config, bind).expect("server");
            let client =
                QuicClient::bind(bind, std::slice::from_ref(&ca), settings).expect("client");
            let address = endpoint.local_addr().expect("server address");
            let accept = async { endpoint.accept().await.expect("incoming connection").await };
            let (connected, accepted) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(client.connect(address, "localhost"), accept)
            })
            .await
            .expect("handshake finished");
            if let Some(expected) = expected {
                assert_eq!(
                    connected.expect("handshake success").key_exchange_group(),
                    Some(expected)
                );
                let connection = accepted.expect("server accepted");
                if expected == rustls::NamedGroup::X25519MLKEM768 {
                    let data = connection
                        .handshake_data()
                        .expect("server metadata")
                        .downcast::<QuicHandshakeData>()
                        .expect("authenticated QUIC metadata");
                    assert_eq!(data.key_exchange_group, Some(expected));
                }
            } else {
                assert!(matches!(connected, Err(QuicError::RequiredHybrid(_))));
                assert!(accepted.is_err());
            }
        }
    }

    fn spawn_server(settings: QuicConfig) -> TestServer {
        let (certificate, key, ca) = test_certificate();
        let config = build_server_config(std::slice::from_ref(&certificate), &key, &settings)
            .expect("server config");
        let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().expect("bind address"))
            .expect("server endpoint");
        let addr = endpoint.local_addr().expect("server address");
        let accept_endpoint = endpoint.clone();
        tokio::spawn(async move {
            while let Some(connecting) = accept_endpoint.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = connecting.await {
                        echo_connection(connection).await;
                    }
                });
            }
        });
        TestServer {
            endpoint,
            addr,
            certificate: ca,
        }
    }

    async fn echo_connection(connection: quinn::Connection) {
        let datagram_connection = connection.clone();
        tokio::spawn(async move {
            while let Ok(data) = datagram_connection.read_datagram().await {
                if datagram_connection.send_datagram(data).is_err() {
                    break;
                }
            }
        });
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            tokio::spawn(async move {
                if let Ok(payload) = recv.read_to_end(4 << 20).await {
                    if send.write_all(&payload).await.is_ok() {
                        let _ = send.finish();
                    }
                }
            });
        }
    }

    fn client_settings(zero_rtt: ZeroRttPolicy) -> QuicConfig {
        QuicConfig {
            alpn: vec![b"echo".to_vec()],
            max_idle_timeout: Duration::from_secs(10),
            keep_alive_interval: None,
            zero_rtt,
            ..QuicConfig::default()
        }
    }

    fn server_settings() -> QuicConfig {
        QuicConfig {
            alpn: vec![b"echo".to_vec()],
            max_idle_timeout: Duration::from_secs(10),
            keep_alive_interval: None,
            zero_rtt: ZeroRttPolicy::Opportunistic,
            ..QuicConfig::default()
        }
    }

    async fn echo_round_trip(session: &QuicSession, payload: &[u8]) {
        let (mut send, mut recv) = session.open_bi().await.expect("open bi");
        send.write_all(payload).await.expect("write payload");
        send.finish().expect("finish stream");
        let echoed = recv.read_to_end(4 << 20).await.expect("read echo");
        assert_eq!(echoed, payload);
    }

    #[test]
    fn configuration_is_validated_before_use() {
        let empty_alpn = QuicConfig {
            alpn: Vec::new(),
            ..QuicConfig::default()
        };
        assert!(matches!(empty_alpn.validate(), Err(QuicError::Config(_))));
        let zero_idle = QuicConfig {
            max_idle_timeout: Duration::ZERO,
            ..QuicConfig::default()
        };
        assert!(zero_idle.validate().is_err());
        let small_mtu = QuicConfig {
            initial_mtu: 1000,
            ..QuicConfig::default()
        };
        assert!(small_mtu.validate().is_err());
        let long_keepalive = QuicConfig {
            keep_alive_interval: Some(Duration::from_secs(60)),
            ..QuicConfig::default()
        };
        assert!(long_keepalive.validate().is_err());
        let zero_streams = QuicConfig {
            max_concurrent_bidi_streams: 0,
            ..QuicConfig::default()
        };
        assert!(zero_streams.validate().is_err());

        assert!(QuicConfig::default().validate().is_ok());
    }

    #[tokio::test]
    async fn handshake_streams_and_datagrams_round_trip() {
        let server = spawn_server(server_settings());
        let client = QuicClient::bind(
            "127.0.0.1:0".parse().expect("client bind"),
            std::slice::from_ref(&server.certificate),
            client_settings(ZeroRttPolicy::Disabled),
        )
        .expect("client");
        let mut session = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect(server.addr, "localhost"),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        assert!(!session.early_data_attempted());
        assert!(!session.zero_rtt_accepted().await);

        echo_round_trip(&session, b"hello over QUIC").await;
        session
            .send_datagram(Bytes::from_static(b"unreliable"))
            .expect("send datagram");
        let datagram = tokio::time::timeout(Duration::from_secs(2), session.read_datagram())
            .await
            .expect("datagram timeout")
            .expect("read datagram");
        assert_eq!(datagram.as_ref(), b"unreliable");

        session.close(0, b"done");
        client.close();
        server.endpoint.close(VarInt::from_u32(0), b"done");
    }

    #[tokio::test]
    async fn handshake_and_stream_survive_packet_loss() {
        let server = spawn_server(server_settings());
        let proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("proxy bind"));
        let proxy_addr = proxy.local_addr().expect("proxy addr");
        let server_addr = server.addr;
        let proxy_task = {
            let proxy = Arc::clone(&proxy);
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 65535];
                let mut client_addr: Option<SocketAddr> = None;
                let mut counter = 0_u64;
                loop {
                    let Ok((size, source)) = proxy.recv_from(&mut buffer).await else {
                        break;
                    };
                    counter = counter.wrapping_add(1);
                    if counter.is_multiple_of(7) {
                        continue;
                    }
                    if source == server_addr {
                        if let Some(client) = client_addr {
                            let _ = proxy.send_to(&buffer[..size], client).await;
                        }
                    } else {
                        client_addr = Some(source);
                        let _ = proxy.send_to(&buffer[..size], server_addr).await;
                    }
                }
            })
        };
        let client = QuicClient::bind(
            "127.0.0.1:0".parse().expect("client bind"),
            std::slice::from_ref(&server.certificate),
            client_settings(ZeroRttPolicy::Disabled),
        )
        .expect("client");
        let session = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect(proxy_addr, "localhost"),
        )
        .await
        .expect("lossy connect timeout")
        .expect("lossy connect");
        let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
        tokio::time::timeout(Duration::from_secs(15), echo_round_trip(&session, &payload))
            .await
            .expect("lossy echo timeout");
        session.close(0, b"done");
        proxy_task.abort();
        client.close();
        server.endpoint.close(VarInt::from_u32(0), b"done");
    }

    #[tokio::test]
    async fn required_zero_rtt_fails_closed_without_resumption() {
        let server = spawn_server(server_settings());
        let client = QuicClient::bind(
            "127.0.0.1:0".parse().expect("client bind"),
            std::slice::from_ref(&server.certificate),
            client_settings(ZeroRttPolicy::Required),
        )
        .expect("client");
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect(server.addr, "localhost"),
        )
        .await
        .expect("timeout")
        .err()
        .expect("required 0-RTT must fail without a resumption ticket");
        assert!(matches!(error, QuicError::ZeroRtt(_)));
        client.close();
        server.endpoint.close(VarInt::from_u32(0), b"done");
    }

    #[tokio::test]
    async fn opportunistic_zero_rtt_falls_back_to_full_handshake() {
        let server = spawn_server(server_settings());
        let client = QuicClient::bind(
            "127.0.0.1:0".parse().expect("client bind"),
            std::slice::from_ref(&server.certificate),
            client_settings(ZeroRttPolicy::Opportunistic),
        )
        .expect("client");
        let session = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect(server.addr, "localhost"),
        )
        .await
        .expect("timeout")
        .expect("connect");
        assert_eq!(session.connection().remote_address(), server.addr);
        echo_round_trip(&session, b"fallback").await;
        session.close(0, b"done");
        client.close();
        server.endpoint.close(VarInt::from_u32(0), b"done");
    }

    #[tokio::test]
    async fn closed_endpoint_reports_connect_error_not_hang() {
        let server = spawn_server(server_settings());
        let addr = server.addr;
        server.endpoint.close(VarInt::from_u32(0), b"gone");
        let client = QuicClient::bind(
            "127.0.0.1:0".parse().expect("client bind"),
            std::slice::from_ref(&server.certificate),
            client_settings(ZeroRttPolicy::Disabled),
        )
        .expect("client");
        let result =
            tokio::time::timeout(Duration::from_secs(6), client.connect(addr, "localhost"))
                .await
                .expect("timeout");
        assert!(result.is_err());
    }
}
