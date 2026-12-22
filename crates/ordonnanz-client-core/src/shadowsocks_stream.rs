//! Shadowsocks 2022 TCP forwarding, with per-direction framing and bounded buffers.

use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ordonnanz_core::Target;
use ordonnanz_protocols::ss2022::{Method, TcpReceiver, TcpSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    outbound::{OutboundError, OutboundIo},
    relay_stream::RelayStream,
};

pub(crate) fn credentials(
    method: &str,
    password: &str,
) -> Result<(Method, Vec<u8>), OutboundError> {
    let method = [
        Method::Aes128Gcm,
        Method::Aes256Gcm,
        Method::ChaCha20Poly1305,
    ]
    .into_iter()
    .find(|candidate| candidate.name() == method)
    .ok_or_else(|| OutboundError::Unsupported("select a Shadowsocks 2022 cipher".into()))?;
    let message = || {
        OutboundError::InvalidConfig(format!(
            "Shadowsocks 2022 requires one base64 key of {} bytes",
            method.key_len(),
        ))
    };
    let key = STANDARD.decode(password).map_err(|_| message())?;
    if key.len() != method.key_len() {
        return Err(message());
    }
    Ok((method, key))
}

pub(crate) async fn open(
    mut socket: Box<dyn OutboundIo>,
    method: Method,
    key: Vec<u8>,
    target: &Target,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    let mut salt = vec![0; method.salt_len()];
    let padding_len = getrandom::u32().map_err(|error| OutboundError::Random(error.to_string()))?
        as usize
        % ordonnanz_protocols::ss2022::MAX_PADDING
        + 1;
    let mut padding = vec![0; padding_len];
    for data in [&mut salt, &mut padding] {
        getrandom::fill(data).map_err(|error| OutboundError::Random(error.to_string()))?;
    }
    let (header, mut sender, _) =
        TcpSender::start(method, &key, &salt, unix_time()?, target, &padding, &[])
            .map_err(io::Error::other)?;
    socket.write_all(&header).await?;
    socket.flush().await?;
    let (reader, mut writer) = tokio::io::split(socket);
    let application = RelayStream::new(|relay| async move {
        let (mut from_app, mut to_app) = tokio::io::split(relay);
        let upstream = async {
            let mut chunk = [0; 16 * 1024];
            loop {
                let size = from_app.read(&mut chunk).await?;
                if size == 0 {
                    return writer.shutdown().await;
                }
                let sealed = sender
                    .seal_chunk(&chunk[..size])
                    .map_err(io::Error::other)?;
                writer.write_all(&sealed).await?;
            }
        };
        let downstream = async {
            let mut receiver = TcpReceiver::open(reader, method, &key, &salt, unix_time).await?;
            while let Some(chunk) = receiver.read_chunk().await? {
                to_app.write_all(&chunk).await?;
            }
            to_app.shutdown().await
        };
        let _ = tokio::try_join!(upstream, downstream);
    });
    Ok(Box::new(application))
}

fn unix_time() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shadowsocks_relays_multiple_authenticated_chunks() {
        use ordonnanz_core::Host;
        use ordonnanz_protocols::ss2022::{decode_request, encode_response};
        let target = Target::new(Host::Domain("echo.invalid".into()), 443);
        let expected = target.clone();
        let key = [7; 16];
        let method = Method::Aes128Gcm;
        let (client, mut server) = tokio::io::duplex(1024);
        let peer = tokio::spawn(async move {
            let mut data = Vec::new();
            server.read_to_end(&mut data).await.expect("read request");
            let now = unix_time().expect("time");
            let request = decode_request(method, &key, &data, now).expect("request");
            assert_eq!(request.target, expected);
            assert_eq!(request.payload, vec![6; 70_000]);
            let response =
                encode_response(method, &key, &[8; 16], &request.salt, now, &request.payload)
                    .expect("response");
            server.write_all(&response).await.expect("send response");
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = open(Box::new(client), method, key.to_vec(), &target)
                .await
                .expect("open");
            client.write_all(&vec![6; 70_000]).await.expect("write");
            client.shutdown().await.expect("half close");
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.expect("receive");
            assert_eq!(data, vec![6; 70_000]);
            peer.await.expect("peer");
        })
        .await
        .expect("round trip");
    }
}
