//! A private loopback HTTPS fixture for the actual desktop release reader and package writer.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer as _, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest as _, Sha256};

use super::{download_package, verified_manifest};
use crate::updater::{UPDATE_SCHEMA, UpdateDecision, UpdateManifest, signing_payload};

const TIMEOUT: Duration = Duration::from_secs(8);
const PACKAGE: &[u8] = b"synthetic Ordonnanz release package";

fn openssl(directory: &Path, args: &[&str]) {
    assert!(
        Command::new("openssl")
            .current_dir(directory)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success(),
        "synthetic certificate generation failed"
    );
}

fn certificate(directory: &Path) -> (rustls::ServerConfig, reqwest::Certificate) {
    openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Ordonnanz Synthetic Release Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
    );
    openssl(
        directory,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
        ],
    );
    std::fs::write(
        directory.join("extensions"),
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    openssl(
        directory,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "1",
            "-days",
            "1",
            "-extfile",
            "extensions",
            "-outform",
            "DER",
            "-out",
            "server.der",
        ],
    );
    openssl(
        directory,
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "server.key",
            "-outform",
            "DER",
            "-out",
            "key.der",
        ],
    );
    let leaf = CertificateDer::from(std::fs::read(directory.join("server.der")).unwrap());
    let key = PrivateKeyDer::try_from(std::fs::read(directory.join("key.der")).unwrap()).unwrap();
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)
        .unwrap();
    let root =
        reqwest::Certificate::from_pem(&std::fs::read(directory.join("ca.pem")).unwrap()).unwrap();
    (server, root)
}

fn serve(listener: TcpListener, tls: rustls::ServerConfig, responses: Vec<(String, Vec<u8>)>) {
    listener.set_nonblocking(true).unwrap();
    let tls = Arc::new(tls);
    let deadline = Instant::now() + TIMEOUT;
    for (path, body) in responses {
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "synthetic HTTPS request timed out"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("synthetic TLS accept failed: {error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        let connection = rustls::ServerConnection::new(Arc::clone(&tls)).unwrap();
        let mut stream = rustls::StreamOwned::new(connection, socket);
        {
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), format!("GET {path} HTTP/1.1"));
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(&body).unwrap();
        stream.flush().unwrap();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
#[ignore = "requires OpenSSL and an isolated loopback listener"]
async fn discovers_downloads_saves_and_rejects_a_tampered_package_over_https() {
    let directory = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (tls, root) = certificate(directory.path());
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_certs_only([root])
        .timeout(TIMEOUT)
        .build()
        .unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let extension = match os {
        "macos" => "dmg",
        "windows" => "exe",
        _ => "deb",
    };
    let path = format!("/ordonnanz-worker.{extension}");
    let target = super::target_candidates()
        .into_iter()
        .next()
        .expect("current target");
    let key = SigningKey::from_bytes(&[0x33; 32]);
    let mut current = semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
    current.patch += 1;
    current.pre = semver::Prerelease::EMPTY;
    current.build = semver::BuildMetadata::EMPTY;
    let mut manifest = UpdateManifest {
        schema_version: UPDATE_SCHEMA,
        version: current.to_string(),
        channel: "stable".to_string(),
        target: target.clone(),
        notes: "Synthetic release".to_string(),
        url: format!("{base}{path}"),
        sha256: hex(&Sha256::digest(PACKAGE)),
        signature: String::new(),
    };
    manifest.signature = hex(&key.sign(signing_payload(&manifest).as_bytes()).to_bytes());
    let json = serde_json::to_vec(&manifest).unwrap();
    let server = std::thread::spawn(move || {
        serve(
            listener,
            tls,
            vec![
                (format!("/stable/{target}.json"), json),
                (path.clone(), PACKAGE.to_vec()),
                (path, b"tampered package".to_vec()),
            ],
        );
    });

    let (offer, decision) = verified_manifest(
        &client,
        &base,
        &hex(key.verifying_key().as_bytes()),
        "stable",
    )
    .await
    .unwrap();
    assert_eq!(decision, UpdateDecision::Available);
    assert_eq!(offer, manifest);
    let staged = download_package(&client, offer.clone()).await.unwrap();
    let filename = staged
        .save_installer(directory.path(), os, arch)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(directory.path().join(filename)).unwrap(),
        PACKAGE
    );
    assert!(matches!(
        download_package(&client, offer).await,
        Err("The update package did not match the signed release.")
    ));
    server.join().unwrap();
}
