//! Loopback TLS 1.3 handshake tests against an independent OpenSSL server, one per
//! fingerprint profile, plus a pinned-certificate failure case.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ordonnanz_transport::tls::handshake::{PinnedCertificateVerifier, TlsClientConfig, connect};
use ordonnanz_transport::tls::hello::{FingerprintProfile, SIG_ML_DSA_65};
use ordonnanz_transport::tls::{TlsError, TlsKeyExchange};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct OpenSslServer {
    child: Child,
    directory: std::path::PathBuf,
    port: u16,
    certificate_der: Vec<u8>,
}

impl OpenSslServer {
    fn start() -> Self {
        Self::start_with_group(None)
    }

    #[allow(clippy::expect_used)]
    fn start_with_group(group: Option<&str>) -> Self {
        Self::start_configured(group, &["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], None)
    }

    #[allow(clippy::expect_used)]
    fn start_configured(
        group: Option<&str>,
        key_options: &[&str],
        signature: Option<&str>,
    ) -> Self {
        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-tls-test-{}-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
            unique_suffix()
        ));
        std::fs::create_dir_all(&directory).expect("create test directory");
        let certificate = directory.join("cert.pem");
        let key = directory.join("key.pem");
        let der = directory.join("cert.der");
        let mut req = vec!["req", "-x509", "-newkey"];
        req.extend_from_slice(key_options);
        req.extend_from_slice(&[
            "-nodes",
            "-keyout",
            key.to_str().expect("key path"),
            "-out",
            certificate.to_str().expect("cert path"),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ]);
        run_openssl(&req);
        run_openssl(&[
            "x509",
            "-in",
            certificate.to_str().expect("cert path"),
            "-outform",
            "DER",
            "-out",
            der.to_str().expect("der path"),
        ]);
        let certificate_der = std::fs::read(&der).expect("read DER certificate");
        let port = free_port();
        let mut command = Command::new("openssl");
        command.args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            certificate.to_str().expect("cert path"),
            "-key",
            key.to_str().expect("key path"),
            "-tls1_3",
            "-www",
            "-alpn",
            "h2,http/1.1",
        ]);
        if let Some(group) = group {
            command.args(["-groups", group]);
        }
        if let Some(signature) = signature {
            command.args(["-sigalgs", signature]);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn openssl s_server");
        let server = Self {
            child,
            directory,
            port,
            certificate_der,
        };
        wait_until_listening(port);
        server
    }
}

#[tokio::test]
#[allow(clippy::expect_used)]
async fn pinned_mldsa65_certificate_authenticates_against_openssl() {
    let supported = Command::new("openssl")
        .args(["list", "-tls-signature-algorithms"])
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .split(|c: char| c == ':' || c.is_whitespace())
                    .any(|name| name == "mldsa65")
        });
    if !supported {
        eprintln!("OpenSSL TLS mldsa65 signature support is unavailable");
        return;
    }
    let server =
        OpenSslServer::start_configured(Some("X25519MLKEM768"), &["ML-DSA-65"], Some("mldsa65"));
    let mut config = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
        .expect("client configuration")
        .with_alpn(["http/1.1".to_string()])
        .expect("test ALPN")
        .with_verifier(Arc::new(PinnedCertificateVerifier::new(
            server.certificate_der.clone(),
        )));
    config.require_hybrid_key_exchange = true;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
        .await
        .expect("loopback TCP");
    let (mut stream, info) = connect(tcp, &config, None)
        .await
        .expect("ML-DSA-65 handshake");
    assert_eq!(info.key_exchange, TlsKeyExchange::X25519MlKem768);
    assert_eq!(info.certificate_verify_scheme, SIG_ML_DSA_65);
    assert!(!info.reality_pqv_verified);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("HTTPS request");
    stream.flush().await.expect("flush HTTPS request");
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.expect("HTTPS response");
    assert!(body.starts_with(b"HTTP/1.0 200"));
}

impl Drop for OpenSslServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[allow(clippy::expect_used)]
fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[allow(clippy::expect_used)]
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

fn unique_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

fn wait_until_listening(port: u16) {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..250 {
        if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("openssl s_server did not start on port {port}");
}

#[tokio::test]
#[allow(clippy::expect_used)]
async fn all_fingerprints_complete_a_tls13_handshake_and_exchange_http() {
    let server = OpenSslServer::start();
    for profile in [
        FingerprintProfile::Chrome,
        FingerprintProfile::Firefox,
        FingerprintProfile::Safari,
    ] {
        let config = TlsClientConfig::new("localhost", profile)
            .expect("config")
            .with_alpn(["http/1.1".to_string()])
            .expect("alpn")
            .with_verifier(Arc::new(PinnedCertificateVerifier::new(
                server.certificate_der.clone(),
            )));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
            .await
            .expect("connect to openssl");
        let (mut tls, info) = connect(tcp, &config, None)
            .await
            .unwrap_or_else(|error| panic!("{profile:?} handshake failed: {error}"));
        assert!((0x1301..=0x1303).contains(&info.cipher_suite));
        assert_eq!(info.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(info.server_name, "localhost");
        assert!(!info.reality_verified);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        tls.flush().await.expect("flush request");
        let mut response = Vec::new();
        tls.read_to_end(&mut response)
            .await
            .unwrap_or_else(|error| panic!("{profile:?} read failed: {error}"));
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.contains("200 ok"),
            "{profile:?} unexpected response: {text}"
        );
    }
}

#[tokio::test]
#[allow(clippy::expect_used)]
async fn a_wrong_pinned_certificate_fails_the_handshake() {
    let server = OpenSslServer::start();
    let config = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
        .expect("config")
        .with_alpn(["http/1.1".to_string()])
        .expect("alpn")
        .with_verifier(Arc::new(PinnedCertificateVerifier::from_sha256([0_u8; 32])));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
        .await
        .expect("connect");
    let error = connect(tcp, &config, None)
        .await
        .err()
        .expect("handshake must fail");
    let message = error.to_string();
    assert!(
        message.contains("pinned certificate"),
        "unexpected error: {message}"
    );
}

#[tokio::test]
#[allow(clippy::expect_used)]
async fn classical_peer_is_reported_in_warn_and_refused_in_require() {
    let server = OpenSslServer::start_with_group(Some("X25519"));
    let mut config = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
        .expect("config")
        .with_verifier(Arc::new(PinnedCertificateVerifier::new(
            server.certificate_der.clone(),
        )));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
        .await
        .expect("connect warn");
    let (stream, session) = connect(tcp, &config, None)
        .await
        .expect("warn allows old peers");
    assert_eq!(session.key_exchange, TlsKeyExchange::X25519);
    assert!(!session.reality_pqv_verified);
    drop(stream);

    config.require_hybrid_key_exchange = true;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
        .await
        .expect("connect require");
    assert!(matches!(
        connect(tcp, &config, None).await,
        Err(TlsError::HybridKeyExchangeRequired)
    ));
}

#[tokio::test]
#[allow(clippy::expect_used)]
async fn require_accepts_verified_hybrid_exchange_with_classical_authentication() {
    let groups = Command::new("openssl")
        .args(["list", "-tls-groups"])
        .output()
        .expect("OpenSSL");
    if !groups.status.success()
        || !String::from_utf8_lossy(&groups.stdout).contains("X25519MLKEM768")
    {
        eprintln!("OpenSSL does not provide the hybrid server group for this test");
        return;
    }
    let server = OpenSslServer::start_with_group(Some("X25519MLKEM768"));
    let mut config = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
        .expect("config")
        .with_verifier(Arc::new(PinnedCertificateVerifier::new(
            server.certificate_der.clone(),
        )));
    config.require_hybrid_key_exchange = true;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
        .await
        .expect("connect hybrid");
    let (_stream, info) = connect(tcp, &config, None)
        .await
        .expect("strict hybrid session");
    assert_eq!(info.key_exchange, TlsKeyExchange::X25519MlKem768);
    assert!(!info.reality_pqv_verified);
}

async fn measure_tls_handshakes(
    group: &str,
    expected: TlsKeyExchange,
) -> Result<(), Box<dyn std::error::Error>> {
    const WARMUP: usize = 20;
    const MEASURED: usize = 200;

    let server = OpenSslServer::start_with_group(Some(group));
    let configuration = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)?
        .with_verifier(Arc::new(PinnedCertificateVerifier::new(
            server.certificate_der.clone(),
        )));
    let mut samples = Vec::with_capacity(MEASURED);
    let mut sizes = Vec::with_capacity(MEASURED);
    for index in 0..WARMUP + MEASURED {
        let start = std::time::Instant::now();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port)).await?;
        let (mut stream, info) = connect(tcp, &configuration, None).await?;
        let elapsed = start.elapsed().as_micros();
        assert_eq!(info.key_exchange, expected);
        if index >= WARMUP {
            samples.push(elapsed);
            sizes.push(info.handshake_bytes);
        }
        stream.shutdown().await?;
    }
    samples.sort_unstable();
    sizes.sort_unstable();
    println!(
        "{group}: {MEASURED} handshakes, median {} us, p95 {} us, median {} handshake bytes",
        samples[MEASURED / 2],
        samples[MEASURED * 95 / 100 - 1],
        sizes[MEASURED / 2],
    );
    Ok(())
}

#[tokio::test]
#[ignore = "local loopback performance measurement with OpenSSL"]
async fn classical_tls_handshake_measurement() -> Result<(), Box<dyn std::error::Error>> {
    measure_tls_handshakes("X25519", TlsKeyExchange::X25519).await
}

#[tokio::test]
#[ignore = "local loopback performance measurement with OpenSSL hybrid group support"]
async fn hybrid_tls_handshake_measurement() -> Result<(), Box<dyn std::error::Error>> {
    measure_tls_handshakes("X25519MLKEM768", TlsKeyExchange::X25519MlKem768).await
}
