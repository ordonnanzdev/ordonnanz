//! Authenticated VMess TCP and UDP association forwarding over the selected stream.

use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use ordonnanz_core::Target;
use ordonnanz_protocols::vmess::{self, BodyCipher, RequestHeader, VmessCommand, VmessSecurity};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    datagrams::{DatagramReceiver, DatagramSender},
    outbound::{OutboundError, OutboundIo, parse_uuid},
    relay_stream::RelayStream,
    tun::BoxFuture,
};

type SendHalf = Writer<tokio::io::WriteHalf<Box<dyn OutboundIo>>>;
type ReceiveHalf = Reader<tokio::io::ReadHalf<Box<dyn OutboundIo>>>;

pub(crate) fn credentials(
    uuid: &str,
    security: Option<&str>,
) -> Result<([u8; 16], VmessSecurity), OutboundError> {
    let uuid = parse_uuid(uuid)
        .map_err(|_| OutboundError::InvalidConfig("VMess requires a valid UUID".into()))?;
    let security = match security.map(str::to_ascii_lowercase).as_deref() {
        None | Some("" | "auto" | "aes-128-gcm") => VmessSecurity::Aes128Gcm,
        Some("chacha20-poly1305") => VmessSecurity::ChaCha20Poly1305,
        Some(_) => {
            return Err(OutboundError::Unsupported(
                "VMess requires an AEAD body security mode".into(),
            ));
        }
    };
    Ok((uuid, security))
}

pub(crate) async fn open(
    socket: Box<dyn OutboundIo>,
    credentials: ([u8; 16], VmessSecurity),
    target: Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let (mut writer, mut reader) =
        associate(socket, credentials, target, VmessCommand::Tcp).await?;
    let application = RelayStream::new(|relay| async move {
        let (mut from_app, mut to_app) = tokio::io::split(relay);
        let upstream = async {
            let mut chunk = [0; 8192];
            loop {
                let size = from_app.read(&mut chunk).await?;
                writer.send(&chunk[..size]).await?;
                if size == 0 {
                    return writer.socket.shutdown().await;
                }
            }
        };
        let downstream = async {
            while let Some(chunk) = reader.recv().await? {
                to_app.write_all(&chunk).await?;
            }
            to_app.shutdown().await
        };
        let _ = tokio::try_join!(upstream, downstream);
    });
    Ok(Box::new(application))
}

pub(crate) async fn associate(
    mut socket: Box<dyn OutboundIo>,
    (uuid, security): ([u8; 16], VmessSecurity),
    target: Target,
    command: VmessCommand,
) -> Result<(SendHalf, ReceiveHalf), OutboundError> {
    let mut random = [0; 61];
    getrandom::fill(&mut random).map_err(|error| OutboundError::Random(error.to_string()))?;
    let header = RequestHeader {
        request_body_key: std::array::from_fn(|index| random[index]),
        request_body_iv: std::array::from_fn(|index| random[16 + index]),
        response_header: random[32],
        option: vmess::options::CHUNK_STREAM,
        security,
        command,
        target: Some(target),
    };
    let padding = &random[46..46 + usize::from(random[45] & 15)];
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as i64;
    let request = vmess::seal_request_header(
        &vmess::command_key(&uuid),
        &header,
        padding,
        stamp,
        std::array::from_fn(|index| random[33 + index]),
        std::array::from_fn(|index| random[37 + index]),
    )
    .map_err(io::Error::other)?;
    let tx = BodyCipher::from_header(&header, false).map_err(io::Error::other)?;
    let rx = BodyCipher::from_header(&header, true).map_err(io::Error::other)?;
    socket.write_all(&request).await?;
    socket.flush().await?;
    let (read, write) = tokio::io::split(socket);
    Ok((
        Writer {
            socket: write,
            cipher: tx,
        },
        Reader {
            socket: read,
            cipher: rx,
            header: Some(header),
        },
    ))
}

pub(crate) struct Writer<W> {
    socket: W,
    cipher: BodyCipher,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    pub(crate) async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.socket
            .write_all(&self.cipher.seal(data).map_err(io::Error::other)?)
            .await?;
        self.socket.flush().await
    }
}

pub(crate) struct Reader<R> {
    socket: R,
    cipher: BodyCipher,
    header: Option<RequestHeader>,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(crate) async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        if let Some(header) = self.header.take() {
            vmess::read_response(&mut self.socket, &header).await?;
        }
        let chunk = self.cipher.read(&mut self.socket).await?;
        Ok((!chunk.is_empty()).then_some(chunk))
    }
}

impl DatagramSender for SendHalf {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Err(OutboundError::Unsupported(
                    "VMess cannot relay empty datagrams".into(),
                ));
            }
            Ok(self.send(payload).await?)
        })
    }
}

impl DatagramReceiver for ReceiveHalf {
    fn recv_datagram(&mut self) -> BoxFuture<'_, Result<Vec<u8>, OutboundError>> {
        Box::pin(async move { self.recv().await?.ok_or(OutboundError::UnexpectedEof) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;

    #[tokio::test]
    async fn vmess_relays_authenticated_stream_and_datagram_payloads() {
        let target = Target::new(Host::Domain("echo.invalid".into()), 443);
        for (command, security) in [
            (VmessCommand::Tcp, VmessSecurity::Aes128Gcm),
            (VmessCommand::Udp, VmessSecurity::ChaCha20Poly1305),
        ] {
            let (client, mut server) = tokio::io::duplex(8192);
            let expected = target.clone();
            let uuid = [7; 16];
            let peer = tokio::spawn(async move {
                let key = vmess::command_key(&uuid);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("time")
                    .as_secs() as i64;
                let mut wire = Vec::new();
                let request = loop {
                    wire.push(server.read_u8().await.expect("request byte"));
                    match vmess::open_request_header(
                        &key,
                        &wire,
                        now,
                        &mut vmess::ReplayFilter::new(),
                    ) {
                        Ok(opened) => break opened.header,
                        Err(vmess::VmessError::Truncated) => {}
                        Err(error) => panic!("request failed: {error}"),
                    }
                };
                assert_eq!(request.target.as_ref(), Some(&expected));
                assert_eq!(request.command, command);
                assert_eq!(request.security, security);
                let mut read = BodyCipher::from_header(&request, false).expect("reader");
                let mut write = BodyCipher::from_header(&request, true).expect("writer");
                let data = read.read(&mut server).await.expect("payload");
                assert_eq!(&data, b"example");
                let header = vmess::seal_response_header(
                    &request.request_body_key,
                    &request.request_body_iv,
                    request.response_header,
                    0,
                )
                .expect("response header");
                server.write_all(&header).await.expect("response");
                server
                    .write_all(&write.seal(&data).expect("response payload"))
                    .await
                    .expect("echo");
            });
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                if command == VmessCommand::Tcp {
                    let mut stream = open(Box::new(client), (uuid, security), target.clone())
                        .await
                        .expect("TCP");
                    stream.write_all(b"example").await.expect("send");
                    let mut data = [0; 7];
                    stream.read_exact(&mut data).await.expect("receive");
                    assert_eq!(&data, b"example");
                } else {
                    let (mut tx, mut rx) =
                        associate(Box::new(client), (uuid, security), target.clone(), command)
                            .await
                            .expect("UDP");
                    tx.send_datagram(b"example").await.expect("send");
                    assert_eq!(&rx.recv_datagram().await.expect("receive"), b"example");
                }
                peer.await.expect("peer");
            })
            .await
            .expect("round trip");
        }
    }
}
