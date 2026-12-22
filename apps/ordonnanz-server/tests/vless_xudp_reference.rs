//! VLESS Vision XUDP round trips against pinned server binaries on loopback.

use std::{
    fs,
    net::Ipv4Addr,
    process::{Child, Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ordonnanz_client_core::outbound::{TlsClientSettings, VlessOutboundConfig, connect_vless_udp};
use ordonnanz_core::{
    Host, Target,
    crypto::{HashAlgorithm, hash},
};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const CERTIFICATE: &[u8] =
    include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der");
const KEY: &[u8] = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const FLOW: &str = "xtls-rprx-vision";

struct Oracle(Child);

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pem(label: &str, der: &[u8]) -> Result<String> {
    let encoded = STANDARD.encode(der);
    let body = encoded
        .as_bytes()
        .chunks(64)
        .map(std::str::from_utf8)
        .collect::<std::result::Result<Vec<_>, _>>()?
        .join("\n");
    Ok(format!(
        "-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"
    ))
}

enum Reference {
    Xray,
    SingBox,
}

impl Reference {
    fn binary_env(&self) -> &'static str {
        match self {
            Self::Xray => "XRAY_BIN",
            Self::SingBox => "SINGBOX_BIN",
        }
    }

    fn config(
        &self,
        port: u16,
        echo_port: u16,
        cert: &std::path::Path,
        key: &std::path::Path,
    ) -> serde_json::Value {
        match self {
            Self::Xray => json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1", "port": port, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": [{"id": UUID, "flow": FLOW}]},
                    "streamSettings": {
                        "network": "tcp", "security": "tls",
                        "tlsSettings": {
                            "minVersion": "1.3",
                            "certificates": [{"certificateFile": cert, "keyFile": key}]
                        }
                    }
                }],
                "outbounds": [{"protocol": "freedom", "settings": {"firewall": [
                    {"action": "allow", "network": "udp", "port": echo_port, "ip": ["127.0.0.1/32"]},
                    {"action": "block", "delay": "0"}
                ]}}]
            }),
            Self::SingBox => json!({
                "log": {"disabled": true},
                "inbounds": [{
                    "type": "vless", "listen": "127.0.0.1", "listen_port": port,
                    "users": [{"uuid": UUID, "flow": FLOW}],
                    "tls": {
                        "enabled": true, "min_version": "1.3",
                        "certificate_path": cert, "key_path": key
                    }
                }],
                "outbounds": [{"type": "direct", "tag": "echo"}],
                "route": {"rules": [
                    {"network": "udp", "ip_cidr": "127.0.0.1/32", "port": echo_port, "outbound": "echo"},
                    {"action": "reject"}
                ]}
            }),
        }
    }
}

async fn vision_xudp_echo(reference: Reference) -> Result<()> {
    let binary =
        std::env::var_os(reference.binary_env()).context("configure the pinned server binary")?;
    let directory = tempfile::tempdir().context("isolated reference config")?;
    let cert_path = directory.path().join("loopback.crt");
    let key_path = directory.path().join("loopback.key");
    fs::write(&cert_path, pem("CERTIFICATE", CERTIFICATE)?).context("write fixture certificate")?;
    fs::write(&key_path, pem("PRIVATE KEY", KEY)?).context("write fixture key")?;

    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("UDP echo socket")?;
    let echo_port = echo.local_addr().context("echo address")?.port();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("reserve port")?;
    let endpoint = listener.local_addr().context("reference endpoint")?;
    drop(listener);
    let config = reference.config(endpoint.port(), echo_port, &cert_path, &key_path);
    let config_path = directory.path().join("config.json");
    fs::write(&config_path, config.to_string()).context("write reference config")?;
    let mut oracle = Oracle(
        Command::new(binary)
            .args(["run", "-c"])
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .context("start reference server")?,
    );
    tokio::time::timeout(Duration::from_secs(12), async {
        while TcpStream::connect(endpoint).await.is_err() {
            ensure!(
                oracle.0.try_wait().context("process status")?.is_none(),
                "reference server exited"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let echo = tokio::spawn(async move {
            let mut datagram = [0; 128];
            for _ in 0..2 {
                let (size, peer) = echo
                    .recv_from(&mut datagram)
                    .await
                    .context("receive loopback datagram")?;
                echo.send_to(&datagram[..size], peer)
                    .await
                    .context("echo loopback datagram")?;
            }
            Ok::<(), anyhow::Error>(())
        });
        let mut tls = TlsClientSettings::new("localhost".into(), Some("chrome".into()), None);
        tls.certificate_sha256 = Some(
            hash(HashAlgorithm::Sha256, CERTIFICATE)
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid SHA256 pin width"))?,
        );
        let config = VlessOutboundConfig {
            server: endpoint.ip().to_string(),
            port: endpoint.port(),
            uuid: UUID.into(),
            flow: Some(FLOW.into()),
            udp_mode: Default::default(),
            encryption: None,
            tls: Some(tls),
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        };
        let target = Target::new(Host::Ipv4(Ipv4Addr::LOCALHOST), echo_port);
        let mut client = connect_vless_udp(&config, target)
            .await
            .context("open Vision XUDP")?;
        for payload in [b"new".as_slice(), b"keep".as_slice()] {
            client
                .send(payload)
                .await
                .context("send through reference")?;
            assert_eq!(
                client.recv().await.context("receive through reference")?,
                payload
            );
        }
        echo.await.context("echo task")??;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("reference round-trip deadline")?
}

#[tokio::test]
#[ignore = "requires XRAY_BIN from the pinned conformance manifest"]
async fn xray_vision_xudp_echo() -> Result<()> {
    vision_xudp_echo(Reference::Xray).await
}

#[tokio::test]
#[ignore = "requires SINGBOX_BIN from the pinned conformance manifest"]
async fn sing_box_vision_xudp_echo() -> Result<()> {
    vision_xudp_echo(Reference::SingBox).await
}
