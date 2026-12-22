//! The engine end-to-end: a real TCP echo behind a real inbound.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::trojan::{self, Command, Request};
use ordonnanz_route::{
    Balancer, BalancerStrategy, Egress, HotServerRouter, ServerAction, ServerRouter, ServerRule,
};
use ordonnanz_server_core::{
    ClientLimits, Credential, DirectDialer, InboundConfig, InboundSecurity, OutboundDialFuture,
    OutboundDialer, OutboundRegistry, Protocol, start, start_secure,
};
use ordonnanz_transport::tls::{
    self, FingerprintProfile, PinnedCertificateVerifier, TlsClientConfig, TlsKeyExchange,
    TlsServerConfig, TlsServerSigningKey,
};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A streaming echo server: every read chunk is echoed immediately, so a quota cut lands
/// mid-flow without the client half-closing first.
async fn stream_echo_server() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                loop {
                    let Ok(read) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok(address)
}

/// An echo server: every connection is read to end and written back.
async fn echo_server() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                if stream.read_to_end(&mut buffer).await.is_ok() {
                    let _ = stream.write_all(&buffer).await;
                }
            });
        }
    });
    Ok(address)
}

fn target(address: SocketAddr) -> Target {
    Target::new(
        Host::Ipv4(match address.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => panic!("the fixture is IPv4"),
        }),
        address.port(),
    )
}

#[tokio::test]
async fn an_authenticated_trojan_connect_is_relayed() {
    let echo = echo_server().await.expect("echo server");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: None,
                password: "correct horse".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");
    let meter = inbound.meter();

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "correct horse",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accepted");

    client
        .write_all(b"hello through the tunnel")
        .await
        .expect("writes");
    client.shutdown().await.expect("half-closes");

    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"hello through the tunnel");

    assert_eq!(meter.connections(), 1);
    assert_eq!(meter.rejected(), 0);
    assert!(meter.bytes_up() >= 23, "up: {}", meter.bytes_up());
    assert!(meter.bytes_down() >= 23, "down: {}", meter.bytes_down());
}

#[tokio::test]
async fn trojan_credentials_and_payload_are_processed_inside_authenticated_tls() {
    let cert = include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der");
    let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
    let mut credentials = TlsServerConfig::new(
        &[cert.to_vec()],
        TlsServerSigningKey::from_p256_pkcs8(key).expect("fixture key"),
    )
    .expect("matching certificate and key");
    credentials.require_hybrid_key_exchange = true;
    let inbound = start_secure(
        InboundConfig {
            tag: "secured-trojan".into(),
            protocol: Protocol::Trojan {
                credentials: vec![Credential {
                    client: None,
                    password: "synthetic-password".into(),
                    limits: None,
                }],
            },
            listen: "127.0.0.1:0".parse().expect("local address"),
            fallback: None,
            on_client_traffic: None,
            outbounds: Default::default(),
            routing: None,
        },
        InboundSecurity::Certificate(credentials),
    )
    .await
    .expect("TLS inbound");
    let target = target(stream_echo_server().await.expect("echo server"));
    let tcp = TcpStream::connect(inbound.address())
        .await
        .expect("TCP connection");
    let mut config = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
        .expect("client config")
        .with_verifier(Arc::new(PinnedCertificateVerifier::new(cert.to_vec())));
    config.require_hybrid_key_exchange = true;
    let (mut client, info) = tls::connect(tcp, &config, None)
        .await
        .expect("authenticated TLS");
    assert_eq!(info.key_exchange, TlsKeyExchange::X25519MlKem768);
    trojan::client_handshake(
        &mut client,
        "synthetic-password",
        &Request {
            command: Command::Connect,
            target,
        },
    )
    .await
    .expect("Trojan header");
    client
        .write_all(b"secured")
        .await
        .expect("TLS-protected payload");
    client.flush().await.expect("payload flushed");
    let mut echo = [0; 7];
    client.read_exact(&mut echo).await.expect("echo");
    assert_eq!(&echo, b"secured");
    assert_eq!(inbound.meter().connections(), 1);
}

#[tokio::test]
async fn a_non_trojan_client_is_replayed_to_the_fallback() {
    let echo = echo_server().await.expect("echo server");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: None,
                password: "secret".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: Some(echo),
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");
    let meter = inbound.meter();

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    client
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .await
        .expect("writes");
    client.shutdown().await.expect("half-closes");

    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(
        echoed, b"GET / HTTP/1.0\r\n\r\n",
        "the server echoes, not the proxy"
    );
    assert_eq!(meter.connections(), 0);
    assert_eq!(meter.rejected(), 1);
}

#[tokio::test]
async fn a_wrong_password_without_a_fallback_closes_the_connection() {
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: None,
                password: "secret".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    client.write_all(b"wrong\r\n").await.expect("writes");
    client.shutdown().await.expect("half-closes");

    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert!(echoed.is_empty(), "the proxy answers nothing");
    assert_eq!(inbound.meter().rejected(), 1);
}

#[tokio::test]
async fn any_configured_password_authenticates() {
    let echo = echo_server().await.expect("echo server");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![
                Credential {
                    client: None,
                    password: "inbound-secret".to_string(),
                    limits: None,
                },
                Credential {
                    client: Some("alice@example".to_string()),
                    password: "client-secret".to_string(),
                    limits: None,
                },
            ],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accepted");
    client
        .write_all(b"client credential")
        .await
        .expect("writes");
    client.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"client credential");
    assert_eq!(inbound.meter().connections(), 1);
    let clients = inbound.meter().clients();
    let alice = clients.get("alice@example").expect("alice is accounted");
    assert_eq!(alice.connections, 1);
    assert_eq!(alice.bytes_up, 17);
    assert_eq!(alice.bytes_down, 17);
}

#[tokio::test]
async fn an_expired_client_is_denied_without_fallback() {
    let echo = echo_server().await.expect("echo server");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: Some("alice@example".to_string()),
                password: "client-secret".to_string(),
                limits: Some(ClientLimits {
                    total_bytes: 0,
                    used_bytes: 0,
                    ip_limit: 0,
                    expires_at: Some(1),
                }),
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: Some(echo),
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.expect("reads");
    assert!(
        response.is_empty(),
        "an expired client gets nothing and no fallback"
    );
    assert_eq!(inbound.meter().connections(), 0);
    assert_eq!(inbound.meter().rejected(), 1);
}

#[tokio::test]
async fn traffic_crosses_the_client_callback_and_exhausts_a_quota() {
    let echo = echo_server().await.expect("echo server");
    let recorded: Arc<Mutex<Vec<(String, u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: Some("alice@example".to_string()),
                password: "client-secret".to_string(),
                limits: Some(ClientLimits {
                    total_bytes: 10,
                    used_bytes: 0,
                    ip_limit: 0,
                    expires_at: None,
                }),
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: Some(Arc::new(move |email, up, down| {
            sink.lock()
                .expect("lock")
                .push((email.to_string(), up, down));
        })),
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut first = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut first,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut first)
        .await
        .expect("accepted");
    first.write_all(b"12345").await.expect("writes");
    first.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    first.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"12345");
    assert_eq!(
        recorded.lock().expect("lock").as_slice(),
        &[("alice@example".to_string(), 5, 5)]
    );

    // Five bytes up plus five bytes down used the whole ten-byte allowance.
    let mut second = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut second,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    second.shutdown().await.expect("half-closes");
    let mut response = Vec::new();
    second.read_to_end(&mut response).await.expect("reads");
    assert!(response.is_empty(), "the exhausted client is refused");
    assert_eq!(inbound.meter().connections(), 1);
    assert_eq!(inbound.meter().rejected(), 1);
}

#[tokio::test]
async fn server_routing_applies_per_user_policy() {
    let echo = echo_server().await.expect("echo server");
    let routing = ServerRouter::compile(
        &[ServerRule::new(ServerAction::Reject).for_users(&["blocked@example"])],
        ServerAction::Route {
            outbound: "direct".to_string(),
        },
        &[],
        &[],
    )
    .expect("compiles");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![
                Credential {
                    client: Some("blocked@example".to_string()),
                    password: "blocked-secret".to_string(),
                    limits: None,
                },
                Credential {
                    client: Some("allowed@example".to_string()),
                    password: "allowed-secret".to_string(),
                    limits: None,
                },
            ],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: Some(echo),
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: Some(Arc::new(HotServerRouter::new(routing))),
    })
    .await
    .expect("starts");

    let mut blocked = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut blocked,
        "blocked-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    let mut response = Vec::new();
    blocked.read_to_end(&mut response).await.expect("reads");
    assert!(
        response.is_empty(),
        "a rejected user gets no echo and no fallback"
    );

    let mut allowed = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut allowed,
        "allowed-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut allowed)
        .await
        .expect("accepted");
    allowed.write_all(b"policy ok").await.expect("writes");
    allowed.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    allowed.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"policy ok");
    assert_eq!(inbound.meter().connections(), 1);
    assert_eq!(inbound.meter().rejected(), 1);
}

#[tokio::test]
async fn an_unwired_route_outcome_fails_closed() {
    let echo = echo_server().await.expect("echo server");
    let routing = ServerRouter::compile(
        &[],
        ServerAction::Route {
            outbound: "edge".to_string(),
        },
        &[],
        &[],
    )
    .expect("compiles");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: None,
                password: "secret".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: Some(echo),
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: Some(Arc::new(HotServerRouter::new(routing))),
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.expect("reads");
    assert!(
        response.is_empty(),
        "a route to an unwired outbound is not dialed direct"
    );
    assert_eq!(inbound.meter().rejected(), 1);
    assert_eq!(inbound.meter().connections(), 0);
}

#[tokio::test]
async fn udp_associate_is_refused_explicitly() {
    let echo = echo_server().await.expect("echo server");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: None,
                password: "secret".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "secret",
        &Request {
            command: Command::UdpAssociate,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    client.shutdown().await.expect("half-closes");

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.expect("reads");
    assert!(
        response.is_empty(),
        "no acceptance for an unimplemented path"
    );
    assert_eq!(inbound.meter().rejected(), 1);
}

#[tokio::test]
async fn mid_flow_quota_exhaustion_cuts_the_active_connection_at_the_allowance() {
    let echo = stream_echo_server().await.expect("echo server");
    let recorded: Arc<Mutex<Vec<(String, u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: Some("alice@example".to_string()),
                password: "client-secret".to_string(),
                limits: Some(ClientLimits {
                    total_bytes: 100,
                    used_bytes: 0,
                    ip_limit: 0,
                    expires_at: None,
                }),
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: Some(Arc::new(move |email, up, down| {
            sink.lock()
                .expect("lock")
                .push((email.to_string(), up, down));
        })),
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accepted");
    client
        .write_all(&[b'x'; 60])
        .await
        .expect("writes 60 bytes");

    let mut echoed = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.read_to_end(&mut echoed),
    )
    .await
    .expect("quota cut closes the flow promptly")
    .expect("reads echoed bytes");
    assert_eq!(
        echoed.len(),
        40,
        "only the remaining 40 bytes may come back"
    );
    assert_eq!(echoed, vec![b'x'; 40]);
    assert_eq!(inbound.meter().bytes_up(), 60);
    assert_eq!(inbound.meter().bytes_down(), 40);
    assert_eq!(
        recorded.lock().expect("lock").as_slice(),
        &[("alice@example".to_string(), 60, 40)]
    );

    // The cut connection no longer authenticates a second flow: the allowance is spent.
    let mut second = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut second,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    let mut response = Vec::new();
    second.read_to_end(&mut response).await.expect("reads");
    assert!(response.is_empty(), "the exhausted client is refused");
    assert_eq!(inbound.meter().connections(), 1);
    assert_eq!(inbound.meter().rejected(), 1);
}

#[tokio::test]
async fn an_idle_flow_is_cut_when_the_client_expires() {
    let echo = stream_echo_server().await.expect("echo server");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: Some("alice@example".to_string()),
                password: "client-secret".to_string(),
                limits: Some(ClientLimits {
                    total_bytes: 0,
                    used_bytes: 0,
                    ip_limit: 0,
                    expires_at: Some(now + 2),
                }),
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accepted");

    let mut buffer = [0_u8; 8];
    let read = tokio::time::timeout(std::time::Duration::from_secs(4), client.read(&mut buffer))
        .await
        .expect("expiry closes the idle flow promptly")
        .expect("reads");
    assert_eq!(read, 0, "the expired connection is closed with no data");
    assert_eq!(inbound.meter().connections(), 1);
}

#[tokio::test]
async fn online_clients_track_active_authenticated_connections() {
    let echo = stream_echo_server().await.expect("echo server");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: Some("alice@example".to_string()),
                password: "client-secret".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        outbounds: Default::default(),
        routing: None,
    })
    .await
    .expect("starts");
    let meter = inbound.meter();
    assert!(meter.online_clients().is_empty());

    let mut first = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut first,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut first)
        .await
        .expect("accepted");
    assert_eq!(meter.online_clients().get("alice@example"), Some(&1));

    let mut second = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut second,
        "client-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut second)
        .await
        .expect("accepted");
    assert_eq!(meter.online_clients().get("alice@example"), Some(&2));

    drop(first);
    drop(second);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if meter.online_clients().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "closed connections leave the online map: {:?}",
            meter.online_clients()
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

struct EchoDialer {
    upstream: SocketAddr,
    calls: Mutex<Vec<(Target, Egress)>>,
}

impl OutboundDialer for EchoDialer {
    fn dial(&self, target: Target, egress: Egress) -> OutboundDialFuture<'_> {
        match self.calls.lock() {
            Ok(mut calls) => calls.push((target, egress)),
            Err(poisoned) => poisoned.into_inner().push((target, egress)),
        }
        let upstream = self.upstream;
        Box::pin(async move { TcpStream::connect(upstream).await })
    }
}

#[tokio::test]
async fn egress_action_passes_source_interface_and_mark_to_the_direct_dialer() {
    let echo = echo_server().await.expect("echo server");
    let dialer = Arc::new(EchoDialer {
        upstream: echo,
        calls: Mutex::new(Vec::new()),
    });
    let egress = Egress {
        source: Some("192.0.2.7".parse().expect("documentation source")),
        interface: Some("lo0".to_string()),
        mark: Some(42),
    };
    let routing = ServerRouter::compile(
        &[],
        ServerAction::Egress {
            egress: "edge".to_string(),
        },
        &[("edge", egress.clone())],
        &[],
    )
    .expect("compiles");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![Credential {
                client: Some("alice@example".to_string()),
                password: "secret".to_string(),
                limits: None,
            }],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        routing: Some(Arc::new(HotServerRouter::new(routing))),
        outbounds: Arc::new(OutboundRegistry::from_map(BTreeMap::from([(
            "direct".to_string(),
            Arc::clone(&dialer) as Arc<dyn OutboundDialer>,
        )]))),
    })
    .await
    .expect("starts");

    let mut client = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut client,
        "secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accepted");
    client.write_all(b"egress").await.expect("writes");
    client.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"egress");
    let calls = dialer.calls.lock().expect("lock");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, egress);
}

#[tokio::test]
async fn direct_dialer_applies_fixed_and_per_flow_egress_options() {
    let echo = echo_server().await.expect("echo server");
    let unknown_interface = Egress {
        interface: Some("ordonnanz-no-such-if0".to_string()),
        ..Egress::default()
    };
    let fixed = DirectDialer::with_egress(unknown_interface.clone());
    assert!(
        fixed.dial(target(echo), Egress::default()).await.is_err(),
        "the named outbound's fixed egress must be enforced"
    );
    let direct = DirectDialer::new();
    assert!(
        direct.dial(target(echo), unknown_interface).await.is_err(),
        "a per-flow egress must override and be enforced"
    );
    let plain = direct
        .dial(target(echo), Egress::default())
        .await
        .expect("an unconfigured direct dial still succeeds");
    drop(plain);
}

#[tokio::test]
async fn named_outbound_dialers_handle_route_and_balancer_members() {
    let echo = echo_server().await.expect("echo server");
    let dialer = Arc::new(EchoDialer {
        upstream: echo,
        calls: Mutex::new(Vec::new()),
    });
    let routing = ServerRouter::compile(
        &[
            ServerRule::new(ServerAction::Route {
                outbound: "named".to_string(),
            })
            .for_users(&["route@example"]),
            ServerRule::new(ServerAction::Balancer {
                tag: "group".to_string(),
            })
            .for_users(&["balancer@example"]),
            ServerRule::new(ServerAction::Route {
                outbound: "missing".to_string(),
            })
            .for_users(&["missing@example"]),
        ],
        ServerAction::Reject,
        &[],
        &[Balancer {
            tag: "group".to_string(),
            strategy: BalancerStrategy::Failover,
            members: vec!["named".to_string()],
            fallback: None,
        }],
    )
    .expect("compiles");
    let inbound = start(InboundConfig {
        tag: "trojan-in".to_string(),
        protocol: Protocol::Trojan {
            credentials: vec![
                Credential {
                    client: Some("route@example".to_string()),
                    password: "route-secret".to_string(),
                    limits: None,
                },
                Credential {
                    client: Some("balancer@example".to_string()),
                    password: "balancer-secret".to_string(),
                    limits: None,
                },
                Credential {
                    client: Some("missing@example".to_string()),
                    password: "missing-secret".to_string(),
                    limits: None,
                },
            ],
        },
        listen: "127.0.0.1:0".parse().expect("fixture"),
        fallback: None,
        on_client_traffic: None,
        routing: Some(Arc::new(HotServerRouter::new(routing))),
        outbounds: Arc::new(OutboundRegistry::from_map(BTreeMap::from([(
            "named".to_string(),
            Arc::clone(&dialer) as Arc<dyn OutboundDialer>,
        )]))),
    })
    .await
    .expect("starts");

    // The request target is unreachable directly; only the named dialer can carry it.
    let unreachable: SocketAddr = "192.0.2.1:9".parse().expect("unreachable fixture");
    for (secret, payload) in [
        ("route-secret", b"through route".as_slice()),
        ("balancer-secret", b"through balancer".as_slice()),
    ] {
        let mut client = TcpStream::connect(inbound.address())
            .await
            .expect("connects");
        trojan::client_handshake(
            &mut client,
            secret,
            &Request {
                command: Command::Connect,
                target: target(unreachable),
            },
        )
        .await
        .expect("handshake");
        trojan::client_expect_accept(&mut client)
            .await
            .expect("accepted");
        client.write_all(payload).await.expect("writes");
        client.shutdown().await.expect("half-closes");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("reads");
        assert_eq!(echoed, payload);
    }
    {
        let calls = dialer.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2, "route and balancer both used named dialer");
        assert!(calls.iter().all(|(dialed, egress)| {
            dialed == &target(unreachable) && egress == &Egress::default()
        }));
    }

    // A rule naming a tag with no configured dialer still fails closed.
    let mut missing = TcpStream::connect(inbound.address())
        .await
        .expect("connects");
    trojan::client_handshake(
        &mut missing,
        "missing-secret",
        &Request {
            command: Command::Connect,
            target: target(echo),
        },
    )
    .await
    .expect("handshake");
    let mut response = Vec::new();
    missing.read_to_end(&mut response).await.expect("reads");
    assert!(response.is_empty(), "missing dialer is not dialed direct");
    assert_eq!(inbound.meter().connections(), 2);
    assert_eq!(inbound.meter().rejected(), 1);
}
