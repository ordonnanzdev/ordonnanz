//! Native 1-RTT VLESS Encryption against the pinned loopback server oracle.

use std::{
    io::Write,
    process::{Child, Command, Stdio},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ordonnanz_client_core::outbound::{VlessOutboundConfig, connect_vless_outbound};
use ordonnanz_core::{Host, Target, crypto::pq::MlKem768Key};
use ordonnanz_protocols::reality::x25519_public_key;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct Oracle(Child);

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires XRAY_BIN from the pinned conformance manifest"]
async fn pinned_reference_accepts_both_static_key_types_and_relays_data() {
    let binary = std::env::var_os("XRAY_BIN").expect("configure the pinned server oracle");
    let classical = [0x35; 32];
    let pq = [0x39; 64];
    for (private, public) in [
        (classical.as_slice(), x25519_public_key(&classical).to_vec()),
        (
            pq.as_slice(),
            MlKem768Key::from_seed(&pq).public_key().to_vec(),
        ),
    ] {
        let echo = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback echo");
        let target = echo.local_addr().expect("echo address");
        let echo = tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.expect("oracle reached echo");
            let mut input = [0; 9];
            socket
                .read_exact(&mut input)
                .await
                .expect("receive fixture");
            socket.write_all(&input).await.expect("echo fixture");
        });
        let reserve = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve port");
        let endpoint = reserve.local_addr().expect("oracle address");
        drop(reserve);
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        let config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": endpoint.port(), "protocol": "vless",
                "settings": {
                    "clients": [{"id": uuid}],
                    "decryption": format!("mlkem768x25519plus.native.0s.{}", URL_SAFE_NO_PAD.encode(private))
                }
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"firewall": [
                {"action": "allow", "network": "tcp", "port": target.port(), "ip": ["127.0.0.1/32"]},
                {"action": "block", "delay": "0"}
            ]}}]
        });
        let mut oracle = Oracle(
            Command::new(&binary)
                .args(["run", "-c", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("start oracle"),
        );
        oracle
            .0
            .stdin
            .take()
            .expect("configuration pipe")
            .write_all(config.to_string().as_bytes())
            .expect("write fixture");
        tokio::time::timeout(Duration::from_secs(8), async {
            while TcpStream::connect(endpoint).await.is_err() {
                assert!(oracle.0.try_wait().expect("oracle process state").is_none());
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let outbound = VlessOutboundConfig {
                udp_mode: Default::default(),
                server: endpoint.ip().to_string(),
                port: endpoint.port(),
                uuid: uuid.into(),
                encryption: Some(format!(
                    "mlkem768x25519plus.native.1rtt.{}",
                    URL_SAFE_NO_PAD.encode(public)
                )),
                flow: None,
                tls: None,
                xhttp: None,
                post_quantum: Default::default(),
                mark: None,
            };
            let mut client = connect_vless_outbound(
                &outbound,
                Target::new(Host::Ipv4(std::net::Ipv4Addr::LOCALHOST), target.port()),
            )
            .await
            .expect("authenticate the native encrypted outbound");
            assert!(outbound.post_quantum.confirmed());
            client.write_all(b"reference").await.expect("send fixture");
            client.flush().await.expect("flush fixture");

            let mut reply = [0; 9];
            client
                .read_exact(&mut reply)
                .await
                .expect("receive fixture");
            assert_eq!(&reply, b"reference");
            echo.await.expect("echo task");
        })
        .await
        .expect("oracle handshake and relay deadline");
    }
}
