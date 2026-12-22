//! Interoperability with the pinned REALITY reference client over loopback.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ordonnanz_core::crypto::pq::MlDsa65SigningKey;
use ordonnanz_protocols::reality::{encode_pqv, encode_public_key, x25519_public_key};
use ordonnanz_server_core::{Credential, InboundConfig, InboundSecurity, Protocol, start_secure};
use ordonnanz_transport::tls::RealityServerConfig;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct ReferenceProcess(Child);

impl Drop for ReferenceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires XRAY_BIN from the pinned conformance manifest"]
async fn pinned_reference_client_relays_trojan_with_hybrid_reality_and_pqv() {
    let binary = std::env::var_os("XRAY_BIN").expect("configure the pinned reference client");
    let private = [0x62; 32];
    let short_id = [0x17; 8];
    let key = MlDsa65SigningKey::from_seed(&[0x38; 32]);
    let pqv = encode_pqv(&key.verifying_key().encode()).expect("encode fixture public key");
    let mut tls = RealityServerConfig::new(private, vec![short_id], vec!["localhost".into()])
        .expect("REALITY identity")
        .with_pqv(key);
    tls.require_hybrid_key_exchange = true;
    let echo = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback echo");
    let echo_port = echo.local_addr().expect("echo address").port();
    let echo_task = tokio::spawn(async move {
        let (mut client, _) = echo.accept().await.expect("Trojan relayed to echo");
        let mut payload = [0; 9];
        client
            .read_exact(&mut payload)
            .await
            .expect("fixture payload");
        client.write_all(&payload).await.expect("fixture echo");
    });
    let fallback = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback fallback guard");
    let inbound = start_secure(
        InboundConfig {
            tag: "reference-interop".into(),
            protocol: Protocol::Trojan {
                credentials: vec![Credential {
                    client: None,
                    password: "synthetic-interop".into(),
                    limits: None,
                }],
            },
            listen: "127.0.0.1:0".parse().expect("listener address"),
            fallback: None,
            on_client_traffic: None,
            routing: None,
            outbounds: Default::default(),
        },
        InboundSecurity::Reality {
            config: tls,
            fallback: fallback.local_addr().expect("fallback address"),
        },
    )
    .await
    .expect("start REALITY listener");
    let socks = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve local SOCKS port");
    let socks_address = socks.local_addr().expect("SOCKS address");
    drop(socks);
    let config = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": socks_address.port(), "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [{
            "protocol": "trojan",
            "settings": {"address": "127.0.0.1", "port": inbound.address().port(), "password": "synthetic-interop"},
            "streamSettings": {
                "network": "raw", "security": "reality",
                "realitySettings": {
                    "serverName": "localhost", "fingerprint": "chrome",
                    "password": encode_public_key(&x25519_public_key(&private)),
                    "shortId": "1717171717171717", "mldsa65Verify": pqv
                }
            }
        }]
    });
    let directory = tempfile::tempdir().expect("reference fixture directory");
    let file = directory.path().join("client.json");
    std::fs::write(&file, config.to_string()).expect("write synthetic reference configuration");
    let log_file =
        std::fs::File::create(directory.path().join("reference.log")).expect("reference log");
    let mut reference = ReferenceProcess(
        Command::new(binary)
            .args(["run", "-c"])
            .arg(&file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file)
            .spawn()
            .expect("start pinned reference client"),
    );
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let mut tunnel = loop {
            if let Some(status) = reference.0.try_wait().expect("reference process state") {
                panic!("reference client exited with {status}");
            }
            if let Ok(stream) = TcpStream::connect(socks_address).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        tunnel.write_all(&[5, 1, 0]).await?;
        let mut response = [0; 2];
        tunnel.read_exact(&mut response).await?;
        assert_eq!(response, [5, 0]);
        let [high, low] = echo_port.to_be_bytes();
        tunnel
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])
            .await?;
        let mut header = [0; 4];
        tunnel.read_exact(&mut header).await?;
        assert_eq!(&header[..3], &[5, 0, 0]);
        let address_len = match header[3] {
            1 => 4,
            3 => usize::from(tunnel.read_u8().await?),
            4 => 16,
            _ => panic!("invalid SOCKS response address type"),
        };
        tunnel.read_exact(&mut vec![0; address_len + 2]).await?;
        tunnel.write_all(b"reference").await?;
        let mut reply = [0; 9];
        tunnel.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"reference");
        std::io::Result::Ok(())
    })
    .await;
    if !matches!(result, Ok(Ok(()))) {
        let log =
            std::fs::read_to_string(directory.path().join("reference.log")).unwrap_or_default();
        panic!(
            "live reference handshake failed: {result:?}; {}",
            ordonnanz_observe::redaction::redact(&log)
        );
    }
    echo_task.await.expect("echo completed");
    assert_eq!(inbound.meter().connections(), 1);
    assert_eq!(inbound.meter().rejected(), 0);
}
