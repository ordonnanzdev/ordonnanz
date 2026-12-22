//! Country detection for Local Automatic DNS. The lookup is bound to the physical
//! interface and keeps only the country code. Failure leaves the normal DNS pool usable.

use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use hyper::body::Body;
use hyper_util::rt::TokioIo;
use ordonnanz_client_core::outbound::{OutboundIo, fresh_https_stream_with_policy};

use crate::{profile_test_path::TestEgress, tun_routing::DirectEgress};

const HOST: &str = "1.1.1.1";
const TRACE_PATH: &str = "/cdn-cgi/trace";
const MAX_BODY_BYTES: usize = 2048;

pub(crate) async fn direct_country(
    egress: Arc<dyn DirectEgress>,
    require_hybrid: bool,
) -> Option<String> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let interface_egress = Arc::clone(&egress);
        let interface = tokio::task::spawn_blocking(move || interface_egress.interface())
            .await
            .ok()?
            .ok()?;
        let path = TestEgress::Direct {
            endpoint: SocketAddr::from(([1, 1, 1, 1], 443)),
            bound: Some((egress, interface)),
        };
        // Hold the socket's scoped firewall permit until the HTTPS exchange ends.
        let connection = path.tcp().await.ok()?;
        let (stream, _) = fresh_https_stream_with_policy(connection.stream, HOST, require_hybrid)
            .await
            .ok()?;
        read_country(stream).await
    })
    .await
    .ok()
    .flatten()
}

async fn read_country(stream: Box<dyn OutboundIo>) -> Option<String> {
    let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    let request = hyper::Request::get(TRACE_PATH)
        .header("Host", HOST)
        .header("Connection", "close")
        .body(String::new())
        .ok()?;
    let response = async move {
        let response = client.send_request(request).await.ok()?;
        if response.status() != hyper::StatusCode::OK {
            return None;
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            if let Ok(data) = frame.ok()?.into_data() {
                if bytes.len() + data.len() > MAX_BODY_BYTES {
                    return None;
                }
                bytes.extend_from_slice(&data);
            }
        }
        parse_country(std::str::from_utf8(&bytes).ok()?)
    };
    tokio::pin!(response, driver);
    tokio::select! {
        result = &mut response => result,
        _ = &mut driver => response.await,
    }
}

fn parse_country(trace: &str) -> Option<String> {
    let mut ip = None;
    let mut country = None;
    for (field, value) in trace.lines().filter_map(|line| line.split_once('=')) {
        match field {
            "ip" if ip.is_none() => ip = Some(value.parse::<IpAddr>().ok()?),
            "loc" if country.is_none() => country = Some(value),
            "ip" | "loc" => return None,
            _ => {}
        }
    }
    let code = country?;
    (crate::control::is_public_ip(ip?)
        && code.len() == 2
        && code != "XX"
        && code.bytes().all(|byte| byte.is_ascii_uppercase()))
    .then(|| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn trace_requires_unambiguous_country_and_public_ip() {
        assert_eq!(parse_country("loc=IR\nip=1.1.1.1\n").as_deref(), Some("IR"));
        for trace in [
            "loc=IR\nip=192.168.1.1\n",
            "loc=IR\n",
            "loc=XX\nip=1.1.1.1\n",
            "loc=T1\nip=1.1.1.1\n",
            "loc=IR\nloc=DE\nip=1.1.1.1\n",
        ] {
            assert_eq!(parse_country(trace), None, "{trace:?}");
        }
    }

    #[tokio::test]
    async fn lookup_accepts_framed_success_and_refuses_redirects_and_oversized_bodies() {
        for (status, body, expected) in [
            ("200 OK", "ip=1.1.1.1\nloc=DE\n".to_string(), Some("DE")),
            ("302 Found", "ip=1.1.1.1\nloc=DE\n".to_string(), None),
            ("200 OK", "x".repeat(MAX_BODY_BYTES + 1), None),
        ] {
            let (client, mut server) = tokio::io::duplex(MAX_BODY_BYTES * 2);
            let peer = tokio::spawn(async move {
                let mut request = vec![0; 256];
                let len = server.read(&mut request).await.expect("request");
                assert!(request[..len].starts_with(b"GET /cdn-cgi/trace HTTP/1.1\r\n"));
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                server
                    .write_all(response.as_bytes())
                    .await
                    .expect("response");
            });
            assert_eq!(read_country(Box::new(client)).await.as_deref(), expected);
            peer.await.expect("peer");
        }
    }
}
