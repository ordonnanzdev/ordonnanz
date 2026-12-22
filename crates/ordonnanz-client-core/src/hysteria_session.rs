//! Hysteria 2 authentication over HTTP/3 and bounded TCP and UDP relays.

use std::{io, sync::Arc};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request};
use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::hysteria2::{
    self, AuthRequest, AuthResponse, Defragger, PaddingRange, TcpRequest, TcpResponse, UdpMessage,
};
use ordonnanz_transport::quic::{QuicClient, QuicSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    connector::ProxyOutbound,
    datagrams::{DatagramHalves, DatagramReceiver, DatagramSender},
    outbound::{OutboundError, OutboundIo},
    quic_flow,
    tun::BoxFuture,
};

pub(crate) fn credentials(config: &ProxyOutbound) -> Result<&str, OutboundError> {
    let tls = config
        .tls
        .as_ref()
        .ok_or_else(|| OutboundError::InvalidConfig("Hysteria 2 requires TLS".into()))?;
    if tls.reality.is_some() || tls.certificate_sha256.is_some() {
        return Err(OutboundError::Unsupported(
            "Hysteria 2 requires a system-trusted certificate".into(),
        ));
    }
    if config
        .method
        .as_deref()
        .is_some_and(|method| !matches!(method, "" | "none"))
    {
        return Err(OutboundError::Unsupported(
            "Hysteria 2 obfuscation is unavailable".into(),
        ));
    }
    let password = config
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| OutboundError::InvalidConfig("Hysteria 2 requires a password".into()))?;
    HeaderValue::from_str(password).map_err(|_| {
        OutboundError::InvalidConfig(
            "Hysteria 2 authentication contains an invalid header character".into(),
        )
    })?;
    Ok(password)
}

fn padding(range: PaddingRange) -> Result<String, OutboundError> {
    let mut draws = vec![0; range.max + 1];
    getrandom::fill(&mut draws).map_err(|error| OutboundError::Random(error.to_string()))?;
    let first = getrandom::u32().map_err(|error| OutboundError::Random(error.to_string()))?;
    let mut draws = std::iter::once(first).chain(draws.into_iter().map(u32::from));
    range
        .generate(|| draws.next().unwrap_or_default())
        .map_err(|error| io::Error::other(error).into())
}

pub(crate) struct Session {
    _client: QuicClient,
    session: QuicSession,
    _driver: Driver,
    udp: bool,
}

struct Driver {
    task: tokio::task::AbortHandle,
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn transport(
    config: &ProxyOutbound,
    roots: Option<&[Vec<u8>]>,
) -> Result<Session, OutboundError> {
    let password = credentials(config)?;
    let (client, session) = quic_flow::open(config, roots).await?;
    let (mut h3, requests) =
        h3::client::new(h3_quinn::Connection::new(session.connection().clone()))
            .await
            .map_err(io::Error::other)?;
    let task = tokio::spawn(async move { h3.wait_idle().await }).abort_handle();
    let mut driver = Driver { task, requests };
    let request_padding = padding(hysteria2::AUTH_REQUEST_PADDING)?;
    let headers = AuthRequest {
        auth: password.to_owned(),
        rx: 0,
    }
    .encode_headers(&request_padding)
    .map_err(io::Error::other)?;
    let mut request = Request::post(format!(
        "https://{}{}",
        hysteria2::URL_HOST,
        hysteria2::URL_PATH
    ))
    .body(())
    .map_err(io::Error::other)?;
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?;
        let mut value = HeaderValue::from_str(&value).map_err(io::Error::other)?;
        value.set_sensitive(name.as_str().eq_ignore_ascii_case(hysteria2::HEADER_AUTH));
        request.headers_mut().insert(name, value);
    }
    let mut auth = driver
        .requests
        .send_request(request)
        .await
        .map_err(io::Error::other)?;
    auth.finish().await.map_err(io::Error::other)?;
    let response = auth.recv_response().await.map_err(io::Error::other)?;
    if !AuthResponse::is_auth_success_status(response.status().as_u16()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hysteria 2 authentication was refused",
        )
        .into());
    }
    let received = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.to_string(), value.to_owned()))
        })
        .collect::<Vec<_>>();
    let capabilities = AuthResponse::decode_headers(&received).map_err(io::Error::other)?;
    Ok(Session {
        _client: client,
        session,
        _driver: driver,
        udp: capabilities.udp_enabled,
    })
}

impl Drop for Session {
    fn drop(&mut self) {
        self.session.close(0, b"flow ended");
    }
}

fn authority(target: Target) -> String {
    match target.host {
        Host::Domain(host) => format!("{host}:{}", target.port),
        Host::Ipv4(address) => format!("{address}:{}", target.port),
        Host::Ipv6(address) => format!("[{address}]:{}", target.port),
    }
}

pub(crate) async fn connect(
    config: &ProxyOutbound,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let connection = transport(config, None).await?;
    connect_stream(connection, target).await
}

async fn connect_stream(
    connection: Session,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let (mut send, mut recv) = connection
        .session
        .open_bi()
        .await
        .map_err(io::Error::other)?;
    let request = TcpRequest {
        address: authority(target),
        padding: padding(hysteria2::TCP_REQUEST_PADDING)?.into_bytes(),
    }
    .encode()
    .map_err(io::Error::other)?;
    AsyncWriteExt::write_all(&mut send, &request).await?;
    if !read_tcp_response(&mut recv).await?.ok {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Hysteria 2 refused the target",
        )
        .into());
    }
    Ok(Box::new(quic_flow::QuicIo::new(send, recv, connection)))
}

async fn read_tcp_response(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<TcpResponse> {
    let mut bytes = vec![reader.read_u8().await?];
    for maximum in [hysteria2::MAX_MESSAGE_LENGTH, hysteria2::MAX_PADDING_LENGTH] {
        let first = reader.read_u8().await?;
        let mut length_bytes = [0; 8];
        length_bytes[0] = first;
        let width = 1 << (first >> 6);
        reader.read_exact(&mut length_bytes[1..width]).await?;
        let field = &length_bytes[..width];
        let size = hysteria2::decode_varint(field).map_err(io::Error::other)?.0;
        let size = usize::try_from(size)
            .ok()
            .filter(|size| *size <= maximum)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Hysteria 2 response field is too long",
                )
            })?;
        bytes.extend_from_slice(field);
        let start = bytes.len();
        bytes.resize(start + size, 0);
        reader.read_exact(&mut bytes[start..]).await?;
    }
    TcpResponse::decode(&bytes)
        .map(|(response, _)| response)
        .map_err(io::Error::other)
}

pub(crate) async fn associate(
    config: &ProxyOutbound,
    target: Target,
) -> Result<DatagramHalves, OutboundError> {
    udp_association(transport(config, None).await?, target)
}

fn udp_association(connection: Session, target: Target) -> Result<DatagramHalves, OutboundError> {
    if !connection.udp {
        return Err(OutboundError::Unsupported(
            "Hysteria 2 server disabled UDP".into(),
        ));
    }
    let connection = Arc::new(connection);
    let id = getrandom::u32().map_err(|error| OutboundError::Random(error.to_string()))?;
    let tx = UdpSender {
        connection: Arc::clone(&connection),
        id,
        packet: 1,
        target: authority(target),
    };
    let rx = UdpReceiver {
        connection,
        id,
        defrag: Defragger::new(),
    };
    Ok((Box::new(tx), Box::new(rx)))
}

struct UdpSender {
    connection: Arc<Session>,
    id: u32,
    packet: u16,
    target: String,
}

impl DatagramSender for UdpSender {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let session = &self.connection.session;
            let capacity = session.connection().max_datagram_size().ok_or_else(|| {
                OutboundError::Unsupported("Hysteria 2 upstream has no datagram capacity".into())
            })?;
            let message = UdpMessage {
                session_id: self.id,
                packet_id: self.packet,
                fragment_id: 0,
                fragment_count: 1,
                address: self.target.clone(),
                data: payload.to_vec(),
            };
            self.packet = self.packet.wrapping_add(1).max(1);
            for fragment in
                hysteria2::fragment_udp_message(&message, capacity).map_err(io::Error::other)?
            {
                session
                    .send_datagram(fragment.encode().map_err(io::Error::other)?.into())
                    .map_err(io::Error::other)?;
            }
            Ok(())
        })
    }
}

struct UdpReceiver {
    connection: Arc<Session>,
    id: u32,
    defrag: Defragger,
}

impl DatagramReceiver for UdpReceiver {
    fn recv_datagram(&mut self) -> BoxFuture<'_, Result<Vec<u8>, OutboundError>> {
        Box::pin(async move {
            loop {
                let bytes = self
                    .connection
                    .session
                    .read_datagram()
                    .await
                    .map_err(io::Error::other)?;
                let message = UdpMessage::decode(&bytes).map_err(io::Error::other)?;
                if message.session_id == self.id {
                    if let Some(message) = self.defrag.feed(message) {
                        return Ok(message.data);
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{connector::ProxyProtocol, quic_flow::fixture};
    use std::time::Duration;

    #[tokio::test]
    async fn hysteria_authenticates_over_http3_and_relays_tcp_and_udp() {
        let (endpoint, config, roots) = fixture::upstream(ProxyProtocol::Hysteria2);
        let target = Target::new(Host::Domain("echo.invalid".into()), 443);
        let echo = b"example";
        let peer = tokio::spawn(async move {
            for udp in [false, true] {
                let session = endpoint
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("TLS");
                let mut h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(session.clone()))
                        .await
                        .expect("HTTP/3");
                let resolver = h3
                    .accept()
                    .await
                    .expect("accept request")
                    .expect("auth request");
                let (request, mut stream) = resolver.resolve_request().await.expect("request");
                assert_eq!(
                    request.uri().authority().expect("authority").host(),
                    hysteria2::URL_HOST
                );
                assert_eq!(request.uri().path(), hysteria2::URL_PATH);
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(
                    request.headers()[hysteria2::HEADER_AUTH],
                    "example-password"
                );
                let caps = AuthResponse {
                    udp_enabled: true,
                    rx: hysteria2::RxRate::Auto,
                };
                let mut answer = http::Response::builder().status(hysteria2::STATUS_AUTH_OK);
                for (name, value) in caps.encode_headers("").expect("encode") {
                    answer = answer.header(name, value);
                }
                stream
                    .send_response(answer.body(()).expect("reply"))
                    .await
                    .expect("auth reply");
                stream.finish().await.expect("finish auth response");
                if udp {
                    let mut receiver = Defragger::new();
                    loop {
                        let datagram = session.read_datagram().await.expect("datagram");
                        let done = receiver.feed(UdpMessage::decode(&datagram).expect("frame"));
                        session.send_datagram(datagram).expect("echo datagram");
                        if let Some(message) = done {
                            assert_eq!(message.address, "echo.invalid:443");
                            assert_eq!(message.data, vec![8; 2500]);
                            break;
                        }
                    }
                } else {
                    let (mut send, mut receive) = session.accept_bi().await.expect("stream");
                    let mut request = Vec::new();
                    loop {
                        request.push(
                            AsyncReadExt::read_u8(&mut receive)
                                .await
                                .expect("request byte"),
                        );
                        match TcpRequest::decode(&request) {
                            Ok((request, _)) => {
                                assert_eq!(request.address, "echo.invalid:443");
                                break;
                            }
                            Err(hysteria2::Hysteria2Error::Truncated) => {}
                            Err(error) => panic!("invalid request: {error}"),
                        }
                    }
                    let ok = TcpResponse {
                        ok: true,
                        message: "ok".into(),
                        padding: vec![0; 128],
                    };
                    AsyncWriteExt::write_all(&mut send, &ok.encode().expect("TCP status"))
                        .await
                        .expect("status");
                    let mut data = [0; 7];
                    AsyncReadExt::read_exact(&mut receive, &mut data)
                        .await
                        .expect("payload");
                    assert_eq!(&data, echo);
                    AsyncWriteExt::write_all(&mut send, &data)
                        .await
                        .expect("echo");
                    send.finish().expect("finish");
                }
                session.closed().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(8), async {
            let connection = transport(&config, Some(&roots)).await.expect("TCP session");
            let mut stream = connect_stream(connection, target.clone())
                .await
                .expect("stream");
            stream.write_all(echo).await.expect("send");
            let mut data = [0; 7];
            stream.read_exact(&mut data).await.expect("receive");
            assert_eq!(&data, echo);
            drop(stream);
            let connection = transport(&config, Some(&roots)).await.expect("UDP session");
            let (mut writer, mut reader) = udp_association(connection, target).expect("UDP");
            writer.send_datagram(&vec![8; 2500]).await.expect("send");
            assert_eq!(
                reader.recv_datagram().await.expect("receive"),
                vec![8; 2500]
            );
            drop((writer, reader));
            peer.await.expect("peer");
        })
        .await
        .expect("local relay");
    }
}
