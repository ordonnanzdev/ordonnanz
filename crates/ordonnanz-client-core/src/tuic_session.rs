//! TUIC v5 connections over authenticated QUIC with one transport per flow.

use std::{io, sync::Arc, time::Duration};

use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::tuic::{self, Authenticate, Command, TuicAddress, UdpReassembler};
use ordonnanz_transport::quic::{QuicClient, QuicSession};
use tokio::io::AsyncWriteExt;

use crate::{
    connector::ProxyOutbound,
    datagrams::{DatagramHalves, DatagramReceiver, DatagramSender},
    outbound::{OutboundError, OutboundIo, parse_uuid},
    quic_flow,
    tun::BoxFuture,
};

pub(crate) fn credentials(config: &ProxyOutbound) -> Result<([u8; 16], &str), OutboundError> {
    let tls = config
        .tls
        .as_ref()
        .ok_or_else(|| OutboundError::InvalidConfig("TUIC requires TLS".into()))?;
    if tls.reality.is_some() || tls.certificate_sha256.is_some() {
        return Err(OutboundError::Unsupported(
            "TUIC requires a system-trusted certificate".into(),
        ));
    }
    let uuid = parse_uuid(config.proxy_uuid.as_deref().unwrap_or_default())
        .map_err(|_| OutboundError::InvalidConfig("TUIC requires a valid UUID".into()))?;
    let password = config
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| OutboundError::InvalidConfig("TUIC requires a password".into()))?;
    Ok((uuid, password))
}

fn wire_target(target: Target) -> TuicAddress {
    match target.host {
        Host::Domain(host) => TuicAddress::Domain {
            host,
            port: target.port,
        },
        Host::Ipv4(address) => TuicAddress::Ipv4 {
            address: address.octets(),
            port: target.port,
        },
        Host::Ipv6(address) => TuicAddress::Ipv6 {
            address: address.octets(),
            port: target.port,
        },
    }
}

pub(crate) async fn transport(
    config: &ProxyOutbound,
    roots: Option<&[Vec<u8>]>,
) -> Result<(QuicClient, QuicSession), OutboundError> {
    let (uuid, password) = credentials(config)?;
    let (client, session) = quic_flow::open(config, roots).await?;
    let mut token = [0; tuic::AUTH_TOKEN_LEN];
    session
        .connection()
        .export_keying_material(&mut token, &uuid, password.as_bytes())
        .map_err(|_| io::Error::other("TUIC TLS exporter failed"))?;
    let auth = Command::Authenticate(Authenticate { uuid, token })
        .encode()
        .map_err(io::Error::other)?;
    let mut stream = session.open_uni().await.map_err(io::Error::other)?;
    AsyncWriteExt::write_all(&mut stream, &auth).await?;
    stream.finish().map_err(io::Error::other)?;
    Ok((client, session))
}

pub(crate) async fn connect(
    config: &ProxyOutbound,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let (client, session) = transport(config, None).await?;
    connect_stream(client, session, target).await
}

async fn connect_stream(
    client: QuicClient,
    session: QuicSession,
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let (mut send, recv) = session.open_bi().await.map_err(io::Error::other)?;
    let header = Command::Connect {
        address: wire_target(target),
    }
    .encode()
    .map_err(io::Error::other)?;
    AsyncWriteExt::write_all(&mut send, &header).await?;
    Ok(Box::new(quic_flow::QuicIo::new(
        send,
        recv,
        Running::new(client, session)?,
    )))
}

pub(crate) async fn associate(
    config: &ProxyOutbound,
    target: Target,
) -> Result<DatagramHalves, OutboundError> {
    let (client, session) = transport(config, None).await?;
    udp_association(client, session, target)
}

fn udp_association(
    client: QuicClient,
    session: QuicSession,
    target: Target,
) -> Result<DatagramHalves, OutboundError> {
    let connection = Arc::new(Running::new(client, session)?);
    let sender = UdpSender {
        connection: Arc::clone(&connection),
        next_id: 0,
        target: wire_target(target),
    };
    let receiver = UdpReceiver {
        connection,
        reassembly: UdpReassembler::new(32),
    };
    Ok((Box::new(sender), Box::new(receiver)))
}

struct Running {
    _client: QuicClient,
    session: Arc<QuicSession>,
    heartbeat: tokio::task::AbortHandle,
}

impl Running {
    fn new(client: QuicClient, session: QuicSession) -> Result<Self, OutboundError> {
        let session = Arc::new(session);
        let connection = Arc::clone(&session);
        let frame = Command::Heartbeat.encode().map_err(io::Error::other)?;
        let heartbeat = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            tick.tick().await;
            loop {
                tick.tick().await;
                let _ = connection.send_datagram(frame.clone().into());
            }
        })
        .abort_handle();
        Ok(Self {
            _client: client,
            session,
            heartbeat,
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.heartbeat.abort();
        self.session.close(0, b"flow ended");
    }
}

const ASSOCIATION: u16 = 0;

struct UdpSender {
    connection: Arc<Running>,
    next_id: u16,
    target: TuicAddress,
}

impl DatagramSender for UdpSender {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let session = &self.connection.session;
            let mut address = Vec::new();
            self.target.encode(&mut address).map_err(io::Error::other)?;
            let capacity = session
                .connection()
                .max_datagram_size()
                .and_then(|maximum| maximum.checked_sub(10 + address.len()))
                .ok_or_else(|| {
                    OutboundError::Unsupported("TUIC upstream has no datagram capacity".into())
                })?;
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            let packets =
                tuic::fragment_udp_packet(ASSOCIATION, id, &self.target, payload, capacity)
                    .map_err(io::Error::other)?;
            for packet in packets {
                let frame = Command::Packet(packet).encode().map_err(io::Error::other)?;
                session
                    .send_datagram(frame.into())
                    .map_err(io::Error::other)?;
            }
            Ok(())
        })
    }
}

struct UdpReceiver {
    connection: Arc<Running>,
    reassembly: UdpReassembler,
}

impl DatagramReceiver for UdpReceiver {
    fn recv_datagram(&mut self) -> BoxFuture<'_, Result<Vec<u8>, OutboundError>> {
        Box::pin(async move {
            loop {
                let frame = self
                    .connection
                    .session
                    .read_datagram()
                    .await
                    .map_err(io::Error::other)?;
                let (command, consumed) = Command::decode(&frame).map_err(io::Error::other)?;
                if consumed != frame.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TUIC datagram has trailing bytes",
                    )
                    .into());
                }
                if let Command::Packet(packet) = command {
                    if packet.assoc_id == ASSOCIATION {
                        if let Some(data) =
                            self.reassembly.feed(packet).map_err(io::Error::other)?
                        {
                            return Ok(data.payload);
                        }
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
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn tuic_authenticates_and_relays_tcp_and_fragmented_udp_over_quic() {
        let (endpoint, config, roots) = fixture::upstream(ProxyProtocol::Tuic);
        let target = Target::new(Host::Domain("echo.invalid".into()), 443);
        let destination = wire_target(target.clone());
        let echo = b"example";
        let peer = tokio::spawn(async move {
            for udp in [false, true] {
                let session = endpoint
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("TLS");
                let mut stream = session.accept_uni().await.expect("authentication stream");
                let auth = stream.read_to_end(50).await.expect("authentication");
                let (Command::Authenticate(auth), 50) = Command::decode(&auth).expect("frame")
                else {
                    panic!("expected TUIC authentication");
                };
                assert_eq!(auth.uuid, [7; 16]);
                let mut expected = [0; tuic::AUTH_TOKEN_LEN];
                session
                    .export_keying_material(&mut expected, &auth.uuid, b"example-password")
                    .expect("exporter");
                assert!(auth.verify_token(&expected));
                if udp {
                    let mut receiver = UdpReassembler::new(4);
                    loop {
                        let datagram = session.read_datagram().await.expect("datagram");
                        let (Command::Packet(packet), _) =
                            Command::decode(&datagram).expect("frame")
                        else {
                            panic!("expected TUIC datagram");
                        };
                        let done = receiver.feed(packet).expect("reassemble");
                        session.send_datagram(datagram).expect("echo datagram");
                        if let Some(message) = done {
                            assert_eq!(message.address, destination);
                            assert_eq!(message.payload, vec![3; 4000]);
                            break;
                        }
                    }
                } else {
                    let (mut send, mut receive) = session.accept_bi().await.expect("stream");
                    let encoded = Command::Connect {
                        address: destination.clone(),
                    }
                    .encode()
                    .expect("target");
                    let mut request = vec![0; encoded.len()];
                    AsyncReadExt::read_exact(&mut receive, &mut request)
                        .await
                        .expect("request");
                    assert_eq!(request, encoded);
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
                // Keep the endpoint alive until the client has received the echo.
                session.closed().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(8), async {
            let (client, session) = transport(&config, Some(&roots)).await.expect("TCP session");
            let mut stream = connect_stream(client, session, target.clone())
                .await
                .expect("stream");
            stream.write_all(echo).await.expect("send");
            let mut data = [0; 7];
            stream.read_exact(&mut data).await.expect("receive");
            assert_eq!(&data, echo);
            drop(stream);
            let (client, session) = transport(&config, Some(&roots)).await.expect("UDP session");
            let (mut writer, mut reader) = udp_association(client, session, target).expect("UDP");
            writer.send_datagram(&vec![3; 4000]).await.expect("send");
            assert_eq!(
                reader.recv_datagram().await.expect("receive"),
                vec![3; 4000]
            );
            drop((writer, reader));
            peer.await.expect("peer");
        })
        .await
        .expect("local relay");
    }
}
