//! One authenticated AnyTLS stream per TLS connection, with bounded relay buffers.

use std::io;

use ordonnanz_core::Target;
use ordonnanz_protocols::{
    address,
    anytls::{self, Frame, SessionEvent, SessionState},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::{
    outbound::{OutboundError, OutboundIo},
    relay_stream::RelayStream,
};

pub(crate) async fn open(
    mut tls: Box<dyn OutboundIo>,
    password: &str,
    target: &Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let padding = anytls::PaddingScheme::default();
    let entropy = getrandom::u32().map_err(|error| OutboundError::Random(error.to_string()))?;
    let auth =
        anytls::encode_auth_request_for_scheme(password, &padding, || entropy).map_err(invalid)?;
    let mut session = SessionState::client(padding, 1);
    let settings = session
        .client_settings("Ordonnanz")
        .encode()
        .map_err(invalid)?;
    let (id, syn) = session.open_stream().map_err(invalid)?;
    let mut request = settings;
    request.extend(syn.encode().map_err(invalid)?);
    let address = address::encode(target).map_err(|_| invalid(()))?;
    for frame in session.data_frames(id, &address).map_err(invalid)? {
        request.extend(frame.encode().map_err(invalid)?);
    }
    tls.write_all(&auth).await?;
    write_padded(&mut tls, &mut session, &request).await?;
    let application = RelayStream::new(|relay_end| async move {
        let _ = relay(tls, relay_end, session, id).await;
    });
    Ok(Box::new(application))
}

async fn relay(
    mut tls: Box<dyn OutboundIo>,
    mut application: DuplexStream,
    mut session: SessionState,
    id: u32,
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(anytls::FRAME_HEADER_LEN + anytls::MAX_FRAME_DATA + 1);
    let mut upstream = [0; 8192];
    let mut downstream = [0; 8192];
    loop {
        while let Some(frame) = take_frame(&mut wire)? {
            if frame.command == anytls::Command::UpdatePaddingScheme
                && (frame.data.len() > 1024
                    || frame.data.iter().filter(|byte| **byte == b',').count() > 16)
            {
                return Err(invalid(()));
            }
            for event in session.handle_frame(frame).map_err(invalid)? {
                match event {
                    SessionEvent::Data { data, .. } => application.write_all(&data).await?,
                    SessionEvent::SendFrame(frame) => {
                        write_padded(&mut tls, &mut session, &frame.encode().map_err(invalid)?)
                            .await?;
                    }
                    SessionEvent::CloseStream(_) => return application.shutdown().await,
                    SessionEvent::StreamRejected { .. } | SessionEvent::Alert(_) => {
                        return Err(io::Error::other("AnyTLS upstream rejected the stream"));
                    }
                    _ => {}
                }
            }
        }
        tokio::select! {
            size = tls.read(&mut downstream) => {
                let size = size?;
                if size == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "AnyTLS session ended"));
                }
                wire.extend_from_slice(&downstream[..size]);
            }
            size = application.read(&mut upstream) => {
                let size = size?;
                if size == 0 {
                    let fin = session.close_stream(id).map_err(invalid)?;
                    write_padded(&mut tls, &mut session, &fin.encode().map_err(invalid)?).await?;
                    return tls.shutdown().await;
                }
                for frame in session.data_frames(id, &upstream[..size]).map_err(invalid)? {
                    write_padded(&mut tls, &mut session, &frame.encode().map_err(invalid)?).await?;
                }
            }
        }
    }
}

fn take_frame(wire: &mut Vec<u8>) -> io::Result<Option<Frame>> {
    if wire.len() < anytls::FRAME_HEADER_LEN {
        return Ok(None);
    }
    let size = anytls::FRAME_HEADER_LEN + usize::from(u16::from_be_bytes([wire[5], wire[6]]));
    if wire.len() < size {
        return Ok(None);
    }
    let (frame, _) = Frame::decode(&wire[..size]).map_err(invalid)?;
    wire.drain(..size);
    Ok(Some(frame))
}

async fn write_padded(
    tls: &mut Box<dyn OutboundIo>,
    session: &mut SessionState,
    data: &[u8],
) -> io::Result<()> {
    let mut random_error = None;
    let writes = session
        .pad_client_write(data, || match getrandom::u32() {
            Ok(value) => value,
            Err(error) => {
                random_error = Some(error);
                0
            }
        })
        .map_err(invalid)?;
    if random_error.is_some() {
        return Err(io::Error::other("AnyTLS padding random source failed"));
    }
    for bytes in writes {
        tls.write_all(&bytes).await?;
        tls.flush().await?;
    }
    Ok(())
}

fn invalid<T>(_: T) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS frame or target")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;

    #[tokio::test]
    async fn anytls_relays_target_and_payload_through_framed_session() {
        let target = Target::new(Host::Domain("echo.invalid".into()), 443);
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let expected = target.clone();
        let peer = tokio::spawn(async move {
            let mut auth = vec![0; anytls::AUTH_HEADER_LEN];
            server.read_exact(&mut auth).await.expect("auth header");
            let offset = anytls::AUTH_HASH_LEN;
            let padding = usize::from(u16::from_be_bytes([auth[offset], auth[offset + 1]]));
            auth.resize(auth.len() + padding, 0);
            server
                .read_exact(&mut auth[anytls::AUTH_HEADER_LEN..])
                .await
                .expect("padding");
            anytls::verify_auth_request("fixture-password", &auth).expect("authenticate");
            let mut state = SessionState::server(anytls::PaddingScheme::default(), 1);
            let mut saw_target = false;
            loop {
                let mut header = [0; anytls::FRAME_HEADER_LEN];
                server.read_exact(&mut header).await.expect("frame header");
                let length = usize::from(u16::from_be_bytes([header[5], header[6]]));
                let mut wire = header.to_vec();
                wire.resize(header.len() + length, 0);
                server
                    .read_exact(&mut wire[header.len()..])
                    .await
                    .expect("frame body");
                for event in state
                    .handle_frame(Frame::decode(&wire).expect("frame").0)
                    .expect("session")
                {
                    match event {
                        SessionEvent::SendFrame(frame) => {
                            server
                                .write_all(&frame.encode().expect("encode"))
                                .await
                                .expect("control");
                        }
                        SessionEvent::Data { data, .. } if !saw_target => {
                            assert_eq!(address::decode(&data).expect("destination").0, expected);
                            saw_target = true;
                        }
                        SessionEvent::Data { stream_id, data } => {
                            assert_eq!(&data, b"echo");
                            for frame in state.data_frames(stream_id, &data).expect("payload") {
                                for byte in frame.encode().expect("encode") {
                                    server.write_all(&[byte]).await.expect("echo fragment");
                                }
                            }
                            return;
                        }
                        _ => {}
                    }
                }
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut outbound = open(Box::new(client), "fixture-password", &target)
                .await
                .expect("AnyTLS");
            outbound.write_all(b"echo").await.expect("send");
            let mut response = [0; 4];
            outbound.read_exact(&mut response).await.expect("receive");
            assert_eq!(&response, b"echo");
            peer.await.expect("peer");
        })
        .await
        .expect("round trip");
    }
}
