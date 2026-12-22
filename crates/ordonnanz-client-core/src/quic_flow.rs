//! Verified QUIC transport socket and flow ownership shared by outbound protocols.

use ordonnanz_transport::quic::{QuicClient, QuicConfig, QuicSession, RecvStream, SendStream};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::OnceLock,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    connector::ProxyOutbound,
    outbound::{OutboundError, resolve_endpoint},
};

fn system_roots() -> Result<&'static [Vec<u8>], OutboundError> {
    static ROOTS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| {
        let mut accepted = rustls::RootCertStore::empty();
        rustls_native_certs::load_native_certs()
            .certs
            .into_iter()
            .filter(|certificate| accepted.add(certificate.clone()).is_ok())
            .map(|certificate| certificate.to_vec())
            .collect()
    });
    if roots.is_empty() {
        return Err(OutboundError::InvalidConfig(
            "no usable operating-system roots for QUIC".into(),
        ));
    }
    Ok(roots)
}

pub(crate) async fn open(
    config: &ProxyOutbound,
    roots: Option<&[Vec<u8>]>,
) -> Result<(QuicClient, QuicSession), OutboundError> {
    let tls = config
        .tls
        .as_ref()
        .ok_or_else(|| OutboundError::InvalidConfig("QUIC requires TLS".into()))?;
    if tls.reality.is_some() || tls.certificate_sha256.is_some() {
        return Err(OutboundError::Unsupported(
            "QUIC requires a system-trusted certificate".into(),
        ));
    }
    let peer = resolve_endpoint(&config.server, config.port).await?;
    let bind = SocketAddr::new(
        match peer {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
        0,
    );
    let settings = QuicConfig {
        alpn: vec![b"h3".to_vec()],
        require_hybrid_key_exchange: tls.require_hybrid_key_exchange,
        ..QuicConfig::default()
    };
    let mark = config.mark;
    let read_system_roots = roots.is_none();
    let (transport_socket, system) = tokio::task::spawn_blocking(move || {
        let socket = UdpSocket::bind(bind)?;
        if let Some(mark) = mark {
            mark_socket(&socket, mark)?;
        }
        let system = if read_system_roots {
            Some(system_roots()?)
        } else {
            None
        };
        Ok::<_, OutboundError>((socket, system))
    })
    .await
    .map_err(io::Error::other)??;
    let roots = roots
        .or(system)
        .ok_or_else(|| OutboundError::InvalidConfig("QUIC requires trust roots".into()))?;
    let client =
        QuicClient::from_socket(transport_socket, roots, settings).map_err(io::Error::other)?;
    let session = client
        .connect(peer, &tls.server_name)
        .await
        .map_err(io::Error::other)?;
    tls.record_verified_provider_group(session.key_exchange_group());
    Ok((client, session))
}

#[cfg(target_os = "linux")]
fn mark_socket(socket: &UdpSocket, mark: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    ordonnanz_transport::apply_socket_mark(socket.as_raw_fd(), mark)
}

#[cfg(not(target_os = "linux"))]
fn mark_socket(_: &UdpSocket, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "QUIC socket marks require Linux",
    ))
}

// Keep the QUIC stream pair behind transport-owned wrappers.
pub(crate) struct QuicIo<L> {
    send: SendStream,
    recv: RecvStream,
    _lease: L,
}

impl<L> QuicIo<L> {
    pub(crate) fn new(send: SendStream, recv: RecvStream, lease: L) -> Self {
        Self {
            send,
            recv,
            _lease: lease,
        }
    }
}

impl<L: Unpin> AsyncRead for QuicIo<L> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl<L: Unpin> AsyncWrite for QuicIo<L> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::{connector::ProxyProtocol, outbound::TlsClientSettings};

    pub(crate) fn upstream(
        protocol: ProxyProtocol,
    ) -> (quinn::Endpoint, ProxyOutbound, Vec<Vec<u8>>) {
        let certificate =
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der").to_vec();
        let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
        let settings = QuicConfig {
            alpn: vec![b"h3".to_vec()],
            require_hybrid_key_exchange: true,
            ..QuicConfig::default()
        };
        let server = ordonnanz_transport::quic::build_server_config(
            std::slice::from_ref(&certificate),
            key,
            &settings,
        )
        .expect("fixture TLS config");
        let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().expect("address"))
            .expect("fixture endpoint");
        let mut tls = TlsClientSettings::new("localhost".into(), None, None);
        tls.require_hybrid_key_exchange = true;
        let config = ProxyOutbound {
            protocol,
            server: "127.0.0.1".into(),
            port: endpoint.local_addr().expect("endpoint").port(),
            username: None,
            password: Some("example-password".into()),
            method: None,
            proxy_uuid: Some("07070707-0707-0707-0707-070707070707".into()),
            vmess_security: None,
            tls: Some(tls),
            trojan_server_ack: false,
            post_quantum: Default::default(),
            mark: None,
        };
        let ca = include_bytes!("../../../tests/fixtures/transports/quic/ca.cert.der").to_vec();
        (endpoint, config, vec![ca])
    }
}
