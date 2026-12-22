//! Verify literal server addresses without a DNS service.

use ordonnanz_client_core::outbound::{VlessOutboundConfig, resolve_server};

#[tokio::test]
async fn resolves_ipv4_and_ipv6_literals() -> Result<(), Box<dyn std::error::Error>> {
    for (server, expected) in [
        ("192.0.2.1", "192.0.2.1:443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
    ] {
        let config = VlessOutboundConfig {
            udp_mode: Default::default(),
            server: server.to_string(),
            port: 443,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: None,
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        };
        assert_eq!(
            resolve_server(&config).await?,
            expected.parse::<std::net::SocketAddr>()?,
        );
    }
    Ok(())
}
