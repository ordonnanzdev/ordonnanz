//! Dispatch for validated client outbounds. Socket permissions and endpoint pinning apply
//! before protocol handshakes. Handshake failures never retry using direct egress.

use std::{fmt, io, net::SocketAddr, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::{address, trojan, vmess};
use ordonnanz_transport::TcpOptions;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

use crate::{
    datagrams::{DatagramHalves, DatagramReceiver, DatagramSender},
    outbound::{
        OutboundError, OutboundIo, TlsClientSettings, VlessOutboundConfig, VlessUdpReader,
        VlessUdpWriter, connect_vless_outbound, connect_vless_udp, resolve_endpoint,
    },
    tun::BoxFuture,
    vmess_stream,
};

/// Outbound settings shared by routing, DNS, tests and the device tunnel.
/// The VLESS variant keeps its original serialized shape for live worker handoffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OutboundConfig {
    /// VLESS over the configured TCP transport.
    Vless(VlessOutboundConfig),
    /// An upstream proxy.
    Proxy(ProxyOutbound),
}

/// Protocol spoken by an upstream proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    /// SOCKS version 5, with optional username and password authentication.
    Socks5,
    /// HTTP CONNECT, with optional Basic authentication.
    HttpConnect,
    /// Trojan over verified TLS.
    Trojan,
    /// AnyTLS over verified TLS.
    AnyTls,
    /// Shadowsocks 2022.
    Shadowsocks2022,
    /// VMess with AEAD header and body authentication.
    Vmess,
    /// TUIC v5 over QUIC.
    Tuic,
    /// Hysteria 2 with HTTP/3 authentication.
    Hysteria2,
}

/// Settings for an upstream proxy. Credentials are omitted from debug output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyOutbound {
    /// Wire protocol.
    pub protocol: ProxyProtocol,
    /// Upstream host or pinned IP.
    pub server: String,
    /// Upstream port.
    pub port: u16,
    /// Username for authenticated endpoints.
    pub username: Option<String>,
    /// Password for authenticated endpoints.
    pub password: Option<String>,
    /// Shadowsocks 2022 cipher name for that protocol.
    #[serde(default)]
    pub method: Option<String>,
    /// VMess or TUIC user UUID.
    #[serde(default)]
    pub proxy_uuid: Option<String>,
    /// VMess body cipher name.
    #[serde(default)]
    pub vmess_security: Option<String>,
    /// TLS settings for the upstream proxy connection.
    pub tls: Option<TlsClientSettings>,
    /// Expect the explicit TCP acknowledgement used by the native server.
    #[serde(default)]
    pub trojan_server_ack: bool,
    /// Connection policy and evidence shared with this session's connector clones.
    #[serde(
        default,
        skip_serializing_if = "crate::OutboundPostQuantum::is_default"
    )]
    pub post_quantum: crate::OutboundPostQuantum,
    /// Optional Linux socket mark.
    pub mark: Option<u32>,
}

impl ProxyOutbound {
    fn enforce_key_exchange_policy(&self) -> Result<(), OutboundError> {
        let require = self.post_quantum.require_hybrid_key_exchange
            || self
                .tls
                .as_ref()
                .is_some_and(|tls| tls.require_hybrid_key_exchange);
        if require
            && matches!(
                self.protocol,
                ProxyProtocol::Socks5 | ProxyProtocol::Shadowsocks2022 | ProxyProtocol::Vmess
            )
        {
            return Err(OutboundError::InvalidConfig(
                "ORD3111: this proxy cannot establish a hybrid session; choose a hybrid-capable outbound or use the Warn policy".into(),
            ));
        }
        if require
            && !self
                .tls
                .as_ref()
                .is_some_and(|tls| tls.require_hybrid_key_exchange)
        {
            return Err(OutboundError::InvalidConfig(
                "ORD3111: this proxy requires TLS configured to enforce hybrid key exchange".into(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for ProxyOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyOutbound")
            .field("protocol", &self.protocol)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("mark", &self.mark)
            .finish_non_exhaustive()
    }
}

impl From<VlessOutboundConfig> for OutboundConfig {
    fn from(config: VlessOutboundConfig) -> Self {
        Self::Vless(config)
    }
}

impl OutboundConfig {
    /// Configured or pinned endpoint host.
    pub fn server(&self) -> &str {
        match self {
            Self::Vless(config) => &config.server,
            Self::Proxy(config) => &config.server,
        }
    }

    /// Configured or pinned endpoint port.
    pub fn port(&self) -> u16 {
        match self {
            Self::Vless(config) => config.port,
            Self::Proxy(config) => config.port,
        }
    }

    /// TLS settings used for connection policy and status reporting.
    pub fn tls(&self) -> Option<&TlsClientSettings> {
        match self {
            Self::Vless(config) => config.tls.as_ref(),
            Self::Proxy(config) => config.tls.as_ref(),
        }
    }

    /// Stable profile kind used by the local store.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Vless(_) => "vless",
            Self::Proxy(config) => match config.protocol {
                ProxyProtocol::Socks5 => "socks",
                ProxyProtocol::HttpConnect => "http",
                ProxyProtocol::Trojan => "trojan",
                ProxyProtocol::AnyTls => "anytls",
                ProxyProtocol::Shadowsocks2022 => "ss",
                ProxyProtocol::Vmess => "vmess",
                ProxyProtocol::Tuic => "tuic",
                ProxyProtocol::Hysteria2 => "hysteria2",
            },
        }
    }

    /// VLESS-specific settings for callers that report VLESS diagnostics.
    pub fn as_vless(&self) -> Option<&VlessOutboundConfig> {
        match self {
            Self::Vless(config) => Some(config),
            Self::Proxy(_) => None,
        }
    }

    /// Settings for proxy profiles recorded in the local profile store.
    pub fn as_proxy(&self) -> Option<&ProxyOutbound> {
        match self {
            Self::Vless(_) => None,
            Self::Proxy(config) => Some(config),
        }
    }

    /// Socket mark on this connector.
    pub fn mark(&self) -> Option<u32> {
        match self {
            Self::Vless(config) => config.mark,
            Self::Proxy(config) => config.mark,
        }
    }

    /// Apply a transport socket mark before dialing.
    pub fn set_mark(&mut self, mark: Option<u32>) {
        match self {
            Self::Vless(config) => config.mark = mark,
            Self::Proxy(config) => config.mark = mark,
        }
    }

    /// Pin the server to an address granted by the platform permit plan.
    pub fn pin_server(&mut self, endpoint: SocketAddr) {
        match self {
            Self::Vless(config) => config.pin_server(endpoint),
            Self::Proxy(config) => {
                config.server = endpoint.ip().to_string();
                config.port = endpoint.port();
            }
        }
    }

    /// Whether this connector can currently open an outbound datagram association.
    pub fn supports_udp_association(&self) -> bool {
        match self {
            Self::Vless(config) => config.supports_udp_association(),
            Self::Proxy(config) => {
                matches!(
                    config.protocol,
                    ProxyProtocol::Vmess | ProxyProtocol::Tuic | ProxyProtocol::Hysteria2
                ) || (config.protocol == ProxyProtocol::Trojan && !config.trojan_server_ack)
            }
        }
    }

    /// Whether the upstream endpoint only accepts QUIC as its transport.
    pub fn uses_quic(&self) -> bool {
        self.as_proxy().is_some_and(|config| {
            matches!(
                config.protocol,
                ProxyProtocol::Tuic | ProxyProtocol::Hysteria2
            )
        })
    }

    /// Policy and observed success for this outbound.
    pub fn post_quantum(&self) -> &crate::OutboundPostQuantum {
        match self {
            Self::Vless(config) => &config.post_quantum,
            Self::Proxy(config) => &config.post_quantum,
        }
    }

    /// Whether this compiled outbound must verify hybrid key establishment.
    pub fn requires_hybrid_key_exchange(&self) -> bool {
        self.post_quantum().require_hybrid_key_exchange
            || self
                .tls()
                .is_some_and(|tls| tls.require_hybrid_key_exchange)
    }

    /// Establish a verified QUIC transport without sending application traffic.
    ///
    /// # Errors
    /// Returns an error when this profile has no QUIC transport or the handshake fails.
    pub async fn check_quic(&self) -> Result<(), OutboundError> {
        let config = self
            .as_proxy()
            .filter(|_| self.uses_quic())
            .ok_or_else(|| {
                OutboundError::Unsupported("profile does not use a QUIC transport".into())
            })?;
        let (_client, session) = crate::quic_flow::open(config, None).await?;
        session.close(0, b"probe complete");
        Ok(())
    }
}

/// Open a regular TCP flow using the session's verified XHTTP transports.
/// Other protocols keep their own connection and policy handling.
///
/// # Errors
/// Returns the selected outbound's configuration, handshake or connection error.
pub async fn connect_pooled(
    config: &OutboundConfig,
    target: Target,
    pool: &crate::outbound::XhttpPool,
    generation: u64,
    tag: &str,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    match config {
        OutboundConfig::Vless(vless) if vless.tls.is_some() && vless.xhttp.is_some() => {
            pool.connect(vless, target, generation, tag).await
        }
        _ => connect_outbound(config, target).await,
    }
}

/// Open a target stream through one validated outbound.
///
/// # Errors
///
/// Returns an endpoint, transport or protocol handshake error.
pub async fn connect_outbound(
    config: &OutboundConfig,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let stream = match config {
        OutboundConfig::Vless(config) => connect_vless_outbound(config, target).await,
        OutboundConfig::Proxy(config) => {
            config.enforce_key_exchange_policy()?;
            tokio::time::timeout(Duration::from_secs(10), connect_proxy(config, target))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream proxy handshake timed out",
                    )
                })?
        }
    }?;
    config.post_quantum().confirm();
    Ok(stream)
}

/// An outbound datagram association with independently owned send and receive halves.
pub struct OutboundDatagrams {
    sender: Box<dyn DatagramSender>,
    receiver: Box<dyn DatagramReceiver>,
}

impl OutboundDatagrams {
    /// Send a datagram through the selected protocol.
    ///
    /// # Errors
    ///
    /// Returns an outbound transport or framing error.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), OutboundError> {
        self.sender.send_datagram(payload).await
    }

    /// Receive a datagram through the selected protocol.
    ///
    /// # Errors
    ///
    /// Returns an outbound transport or framing error.
    pub async fn recv(&mut self) -> Result<Vec<u8>, OutboundError> {
        self.receiver.recv_datagram().await
    }

    /// Use the send and receive halves in separate tasks.
    pub fn into_halves(self) -> DatagramHalves {
        (self.sender, self.receiver)
    }
}

impl DatagramSender for VlessUdpWriter {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(self.send(payload))
    }
}

impl DatagramReceiver for VlessUdpReader {
    fn recv_datagram<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<u8>, OutboundError>> {
        Box::pin(self.recv())
    }
}

/// Open a protocol-specific datagram association without falling back to direct UDP.
///
/// # Errors
///
/// Returns an error when the protocol cannot relay datagrams or its transport fails.
pub async fn connect_outbound_udp(
    config: &OutboundConfig,
    target: Target,
) -> Result<OutboundDatagrams, OutboundError> {
    if let OutboundConfig::Proxy(config) = config {
        config.enforce_key_exchange_policy()?;
    }
    let association = match config {
        OutboundConfig::Vless(config) => {
            let (writer, reader) = connect_vless_udp(config, target).await?.into_halves();
            Ok(OutboundDatagrams {
                sender: Box::new(writer),
                receiver: Box::new(reader),
            })
        }
        OutboundConfig::Proxy(config) if config.protocol == ProxyProtocol::Vmess => {
            tokio::time::timeout(Duration::from_secs(10), async {
                let credentials = vmess_credentials(config)?;
                let socket = dial_proxy(config).await?;
                let stream =
                    crate::outbound::secure_upstream_stream(socket, config.tls.as_ref(), false)
                        .await?;
                let (writer, reader) =
                    vmess_stream::associate(stream, credentials, target, vmess::VmessCommand::Udp)
                        .await?;
                Ok(OutboundDatagrams {
                    sender: Box::new(writer),
                    receiver: Box::new(reader),
                })
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "VMess UDP association timed out")
            })?
        }
        OutboundConfig::Proxy(config)
            if matches!(
                config.protocol,
                ProxyProtocol::Tuic | ProxyProtocol::Hysteria2
            ) =>
        {
            let (sender, receiver) = tokio::time::timeout(Duration::from_secs(10), async {
                if config.protocol == ProxyProtocol::Tuic {
                    crate::tuic_session::associate(config, target).await
                } else {
                    crate::hysteria_session::associate(config, target).await
                }
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "QUIC UDP association timed out")
            })??;
            Ok(OutboundDatagrams { sender, receiver })
        }
        OutboundConfig::Proxy(config)
            if config.protocol == ProxyProtocol::Trojan && !config.trojan_server_ack =>
        {
            let stream = tokio::time::timeout(
                Duration::from_secs(10),
                open_trojan(config, trojan::Command::UdpAssociate, target.clone()),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "Trojan UDP association timed out")
            })??;
            let (read, write) = tokio::io::split(stream);
            Ok(OutboundDatagrams {
                sender: Box::new(TrojanSender { write, target }),
                receiver: Box::new(TrojanReceiver { read }),
            })
        }
        _ => Err(OutboundError::Unsupported(
            "this outbound does not provide a UDP association".into(),
        )),
    }?;
    config.post_quantum().confirm();
    Ok(association)
}

struct TrojanSender {
    write: tokio::io::WriteHalf<Box<dyn OutboundIo>>,
    target: Target,
}

impl DatagramSender for TrojanSender {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            trojan::write_datagram(&mut self.write, &self.target, payload).await?;
            Ok(())
        })
    }
}

struct TrojanReceiver {
    read: tokio::io::ReadHalf<Box<dyn OutboundIo>>,
}

impl DatagramReceiver for TrojanReceiver {
    fn recv_datagram<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<u8>, OutboundError>> {
        Box::pin(async move {
            let (_, payload) = trojan::read_datagram(&mut self.read).await?;
            Ok(payload)
        })
    }
}

async fn open_trojan(
    config: &ProxyOutbound,
    command: trojan::Command,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let tls = config
        .tls
        .as_ref()
        .ok_or_else(|| OutboundError::InvalidConfig("Trojan requires verified TLS".into()))?;
    let password = config
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| OutboundError::InvalidConfig("Trojan requires a password".into()))?;
    let socket = dial_proxy(config).await?;
    let mut stream = crate::outbound::secure_upstream_stream(socket, Some(tls), false).await?;
    trojan::client_handshake(&mut stream, password, &trojan::Request { command, target }).await?;
    if config.trojan_server_ack && command == trojan::Command::Connect {
        trojan::client_expect_accept(&mut stream).await?;
    }
    Ok(stream)
}

async fn dial_proxy(config: &ProxyOutbound) -> Result<tokio::net::TcpStream, OutboundError> {
    let address = resolve_endpoint(&config.server, config.port).await?;
    Ok(ordonnanz_transport::dial(
        address,
        TcpOptions {
            mark: config.mark,
            ..TcpOptions::default()
        },
    )
    .await?)
}

async fn connect_proxy(
    config: &ProxyOutbound,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    match config.protocol {
        ProxyProtocol::Tuic => crate::tuic_session::connect(config, target).await,
        ProxyProtocol::Hysteria2 => crate::hysteria_session::connect(config, target).await,
        ProxyProtocol::Shadowsocks2022 => {
            let (method, key) = shadowsocks_credentials(config)?;
            let socket = dial_proxy(config).await?;
            crate::shadowsocks_stream::open(Box::new(socket), method, key, &target).await
        }
        ProxyProtocol::Vmess => {
            let credentials = vmess_credentials(config)?;
            let socket = dial_proxy(config).await?;
            let stream =
                crate::outbound::secure_upstream_stream(socket, config.tls.as_ref(), false).await?;
            vmess_stream::open(stream, credentials, target).await
        }
        ProxyProtocol::Socks5 => {
            let mut stream: Box<dyn OutboundIo> = Box::new(dial_proxy(config).await?);
            open_socks5(&mut stream, config, &target).await?;
            Ok(stream)
        }
        ProxyProtocol::HttpConnect => {
            let socket = dial_proxy(config).await?;
            let stream =
                crate::outbound::secure_upstream_stream(socket, config.tls.as_ref(), true).await?;
            open_http_connect(stream, config, &target).await
        }
        ProxyProtocol::Trojan => open_trojan(config, trojan::Command::Connect, target).await,
        ProxyProtocol::AnyTls => {
            let tls = config.tls.as_ref().ok_or_else(|| {
                OutboundError::InvalidConfig("AnyTLS requires verified TLS".into())
            })?;
            let password = config
                .password
                .as_deref()
                .filter(|password| !password.is_empty())
                .ok_or_else(|| OutboundError::InvalidConfig("AnyTLS requires a password".into()))?;
            let socket = dial_proxy(config).await?;
            let stream = crate::outbound::secure_upstream_stream(socket, Some(tls), false).await?;
            crate::anytls_stream::open(stream, password, &target).await
        }
    }
}

/// Validate the cipher and single pre-shared key of a Shadowsocks 2022 client.
///
/// # Errors
/// Returns a configuration error for unsupported methods or malformed keys.
pub fn validate_shadowsocks(config: &ProxyOutbound) -> Result<(), OutboundError> {
    shadowsocks_credentials(config).map(|_| ())
}

/// Validate the UUID and the authenticated body cipher of a VMess profile.
///
/// # Errors
/// Returns a configuration error for unsupported ciphers or invalid UUIDs.
pub fn validate_vmess(config: &ProxyOutbound) -> Result<(), OutboundError> {
    vmess_credentials(config).map(|_| ())
}

/// Validate credentials and TLS settings for a TUIC v5 profile.
///
/// # Errors
/// Returns a configuration error for unsupported authentication or invalid credentials.
pub fn validate_tuic(config: &ProxyOutbound) -> Result<(), OutboundError> {
    crate::tuic_session::credentials(config).map(|_| ())
}

/// Validate credentials and TLS settings for a Hysteria 2 profile.
///
/// # Errors
/// Returns a configuration error for unsupported authentication or invalid credentials.
pub fn validate_hysteria2(config: &ProxyOutbound) -> Result<(), OutboundError> {
    crate::hysteria_session::credentials(config).map(|_| ())
}

fn vmess_credentials(
    config: &ProxyOutbound,
) -> Result<([u8; 16], vmess::VmessSecurity), OutboundError> {
    vmess_stream::credentials(
        config.proxy_uuid.as_deref().unwrap_or_default(),
        config.vmess_security.as_deref(),
    )
}

fn shadowsocks_credentials(
    config: &ProxyOutbound,
) -> Result<(ordonnanz_protocols::ss2022::Method, Vec<u8>), OutboundError> {
    if config.tls.is_some() {
        return Err(OutboundError::Unsupported(
            "Shadowsocks 2022 requires its native transport".into(),
        ));
    }
    crate::shadowsocks_stream::credentials(
        config.method.as_deref().unwrap_or_default(),
        config.password.as_deref().unwrap_or_default(),
    )
}

fn rejected(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

async fn open_socks5(
    stream: &mut Box<dyn OutboundIo>,
    config: &ProxyOutbound,
    target: &Target,
) -> Result<(), OutboundError> {
    let credentials = config.username.as_deref().zip(config.password.as_deref());
    let method = if credentials.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    if response != [5, method] {
        return Err(rejected("SOCKS5 rejected the configured authentication method").into());
    }
    if let Some((username, password)) = credentials {
        let ulen =
            u8::try_from(username.len()).map_err(|_| rejected("SOCKS5 username is too long"))?;
        let plen =
            u8::try_from(password.len()).map_err(|_| rejected("SOCKS5 password is too long"))?;
        stream.write_all(&[1, ulen]).await?;
        stream.write_all(username.as_bytes()).await?;
        stream.write_all(&[plen]).await?;
        stream.write_all(password.as_bytes()).await?;
        stream.read_exact(&mut response).await?;
        if response != [1, 0] {
            return Err(rejected("SOCKS5 authentication failed").into());
        }
    }
    let endpoint = address::encode(target)
        .map_err(|_| OutboundError::InvalidConfig("invalid SOCKS5 destination".into()))?;
    stream.write_all(&[5, 1, 0]).await?;
    stream.write_all(&endpoint).await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    if reply[..3] != [5, 0, 0] {
        return Err(rejected("SOCKS5 refused the connection").into());
    }
    let address_length = match reply[3] {
        1 => 4,
        3 => usize::from(stream.read_u8().await?),
        4 => 16,
        _ => {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 reply address").into(),
            );
        }
    };
    stream.read_exact(&mut vec![0; address_length + 2]).await?;
    Ok(())
}

async fn open_http_connect(
    mut stream: Box<dyn OutboundIo>,
    config: &ProxyOutbound,
    target: &Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    if target.port == 0
        || matches!(&target.host, Host::Domain(domain) if domain.is_empty() || !domain.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
    {
        return Err(OutboundError::InvalidConfig(
            "invalid HTTP CONNECT destination".into(),
        ));
    }
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((username, password)) = config.username.as_deref().zip(config.password.as_deref()) {
        let credentials = STANDARD.encode(format!("{username}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut buffered = BufReader::new(stream);
    let mut header = Vec::new();
    loop {
        if header.len() == 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response is too large",
            )
            .into());
        }
        header.push(buffered.read_u8().await?);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let Some(status) = std::str::from_utf8(
        header
            .split(|byte| *byte == b'\n')
            .next()
            .unwrap_or_default(),
    )
    .ok()
    .and_then(|line| {
        let mut fields = line.split_ascii_whitespace();
        if !matches!(fields.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
            return None;
        }
        fields.next()?.parse::<u16>().ok()
    }) else {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP CONNECT status").into(),
        );
    };
    if !(200..300).contains(&status) {
        return Err(rejected("HTTP proxy refused the connection").into());
    }
    Ok(Box::new(buffered))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ordonnanz_core::crypto::{HashAlgorithm, hash};
    use ordonnanz_transport::rustls_provider::hybrid_provider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;

    #[tokio::test]
    async fn strict_legacy_proxy_is_rejected_before_stream_or_datagram_dial() {
        let mut tls = TlsClientSettings::new("example.invalid".into(), None, None);
        tls.require_hybrid_key_exchange = true;
        for protocol in [
            ProxyProtocol::Vmess,
            ProxyProtocol::Shadowsocks2022,
            ProxyProtocol::Socks5,
        ] {
            let outbound = OutboundConfig::Proxy(ProxyOutbound {
                protocol,
                server: "invalid host".into(),
                port: 0,
                username: None,
                password: None,
                method: None,
                proxy_uuid: None,
                vmess_security: None,
                tls: Some(tls.clone()),
                trojan_server_ack: false,
                post_quantum: Default::default(),
                mark: None,
            });
            let target = Target::new(Host::Domain("example.invalid".into()), 443);
            assert!(matches!(connect_outbound(&outbound, target.clone()).await,
                Err(OutboundError::InvalidConfig(message)) if message.contains("ORD3111")));
            assert!(matches!(connect_outbound_udp(&outbound, target).await,
                Err(OutboundError::InvalidConfig(message)) if message.contains("ORD3111")));
        }
    }

    #[tokio::test]
    async fn trojan_relays_tcp_and_datagrams_over_authenticated_tls() {
        let cert = include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der");
        let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
        let config = rustls::ServerConfig::builder_with_provider(hybrid_provider(true))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .expect("fixture certificate");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let port = listener.local_addr().expect("address").port();
        let target = Target::new(Host::Domain("echo.invalid".into()), 443);
        let remote_target = target.clone();
        let peer = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            for command in [trojan::Command::Connect, trojan::Command::UdpAssociate] {
                let (socket, _) = listener.accept().await.expect("connect");
                let mut stream = acceptor.accept(socket).await.expect("authenticated TLS");
                let handshake = trojan::server_handshake(&mut stream, "test-password")
                    .await
                    .expect("Trojan request");
                let trojan::HandshakeOutcome::Authenticated(request) = handshake else {
                    panic!("fixture must authenticate");
                };
                assert_eq!(request.command, command);
                assert_eq!(request.target, remote_target);
                match command {
                    trojan::Command::Connect => {
                        let mut data = [0; 4];
                        stream.read_exact(&mut data).await.expect("TCP payload");
                        stream.write_all(&data).await.expect("reply");
                    }
                    trojan::Command::UdpAssociate => {
                        let (target, data) = trojan::read_datagram(&mut stream)
                            .await
                            .expect("UDP payload");
                        assert_eq!(target, remote_target);
                        trojan::write_datagram(&mut stream, &target, &data)
                            .await
                            .expect("UDP reply");
                    }
                }
            }
        });
        let mut tls = TlsClientSettings::new("localhost".into(), None, None);
        tls.certificate_sha256 = Some(hash(HashAlgorithm::Sha256, cert).try_into().expect("pin"));
        tls.require_hybrid_key_exchange = true;
        let config = OutboundConfig::Proxy(ProxyOutbound {
            protocol: ProxyProtocol::Trojan,
            server: "127.0.0.1".into(),
            port,
            username: None,
            password: Some("test-password".into()),
            method: None,
            proxy_uuid: None,
            vmess_security: None,
            tls: Some(tls),
            trojan_server_ack: false,
            post_quantum: Default::default(),
            mark: None,
        });
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut stream = connect_outbound(&config, target.clone())
                .await
                .expect("Trojan TCP");
            stream.write_all(b"echo").await.expect("send TCP");
            stream.flush().await.expect("flush TCP");
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.expect("read TCP");
            assert_eq!(&reply, b"echo");
            assert!(config.supports_udp_association());
            let mut datagrams = connect_outbound_udp(&config, target)
                .await
                .expect("Trojan UDP");
            datagrams.send(b"example datagram").await.expect("send UDP");
            assert_eq!(
                datagrams.recv().await.expect("read UDP"),
                b"example datagram"
            );
            peer.await.expect("peer");
        })
        .await
        .expect("bounded round trip");
    }
}
