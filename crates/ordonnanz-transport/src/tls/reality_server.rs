//! Authenticate REALITY before opening an application stream or handing the exact input to fallback.

use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ordonnanz_core::crypto::pq::ML_KEM_768_PUBLIC_KEY_LEN;
use ordonnanz_core::crypto::pq::MlDsa65SigningKey;
use ordonnanz_protocols::reality::{
    certificate_hmac, certificate_hmac_transcript, open_client_hello_session, reality_auth_key,
    x25519_shared_secret,
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use super::server::{
    ClientHello, ServerAuthentication, TlsServerSessionInfo, TlsServerSigningKey, TlsServerStream,
    accept_with_certificate, encode_certificate_chain, initial_client_hello, validate_alpn,
};
use super::{TlsError, validate_server_name};

const CAPTURE_LIMIT: usize = 128 * 1024;
const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(120);

/// Cryptographic credentials and authentication policy for one REALITY listener.
pub struct RealityServerConfig {
    private_key: Zeroizing<[u8; 32]>,
    short_ids: Vec<[u8; 8]>,
    server_names: Vec<String>,
    alpn: Vec<String>,
    pqv: Option<MlDsa65SigningKey>,
    /// Require hybrid X25519MLKEM768 for authenticated TLS connections.
    pub require_hybrid_key_exchange: bool,
    /// Maximum allowed difference between the sealed timestamp and the server clock.
    pub max_clock_skew: Duration,
}

impl RealityServerConfig {
    /// Configure an X25519 private key, permitted short IDs and permitted SNI names.
    ///
    /// # Errors
    /// Refuses an empty set of short IDs or names and invalid TLS server names.
    pub fn new(
        private_key: [u8; 32],
        short_ids: Vec<[u8; 8]>,
        server_names: Vec<String>,
    ) -> Result<Self, TlsError> {
        if short_ids.is_empty() || server_names.is_empty() {
            return Err(TlsError::Unsupported(
                "REALITY needs allowed short IDs and server names".into(),
            ));
        }
        for name in &server_names {
            validate_server_name(name)?;
        }
        Ok(Self {
            private_key: Zeroizing::new(private_key),
            short_ids,
            server_names,
            alpn: Vec::new(),
            pqv: None,
            require_hybrid_key_exchange: false,
            max_clock_skew: DEFAULT_CLOCK_SKEW,
        })
    }

    /// Sign the REALITY transcript with this ML-DSA-65 key.
    pub fn with_pqv(mut self, key: MlDsa65SigningKey) -> Self {
        self.pqv = Some(key);
        self
    }

    /// Require one of these ALPN identifiers in listener preference order.
    ///
    /// # Errors
    /// Refuses invalid or overlong protocol identifiers.
    pub fn with_alpn(mut self, alpn: Vec<String>) -> Result<Self, TlsError> {
        validate_alpn(&alpn)?;
        self.alpn = alpn;
        Ok(self)
    }

    fn authenticate(&self, raw: &[u8], hello: &ClientHello<'_>) -> Option<Zeroizing<[u8; 32]>> {
        let name = hello.server_name.as_deref()?;
        if !self
            .server_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
        {
            return None;
        }
        let public = match hello.classical {
            Some(share) => share,
            None => hello.hybrid?.get(ML_KEM_768_PUBLIC_KEY_LEN..)?,
        };
        let public: &[u8; 32] = public.try_into().ok()?;
        let shared = Zeroizing::new(x25519_shared_secret(&self.private_key, public).ok()?);
        let sealed = open_client_hello_session(raw, hello.random, &shared).ok()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if now.abs_diff(u64::from(sealed.timestamp)) > self.max_clock_skew.as_secs() {
            return None;
        }
        let allowed = self
            .short_ids
            .iter()
            .fold(subtle::Choice::from(0), |accepted, id| {
                accepted | sealed.short_id.ct_eq(id)
            });
        if !bool::from(allowed) {
            return None;
        }
        reality_auth_key(&shared, hello.random)
            .ok()
            .map(Zeroizing::new)
    }
}

/// The authenticated connection or the exact received initial bytes for the configured fallback.
pub enum RealityAccept<S> {
    /// REALITY and the TLS Finished message both authenticated.
    Authenticated {
        /// Established TLS stream.
        stream: Box<TlsServerStream<S>>,
        /// Negotiated TLS parameters.
        info: TlsServerSessionInfo,
    },
    /// The initial data did not authenticate and has received no response.
    Fallback {
        /// Original stream, positioned after the captured bytes.
        stream: S,
        /// Exact incoming TLS records already read from the stream.
        prefix: Vec<u8>,
    },
}

/// Accept a REALITY connection or return its initial bytes to the caller's fallback.
///
/// # Errors
/// Refuses oversized input, socket failures and failures after REALITY authentication.
pub async fn accept_reality<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &RealityServerConfig,
) -> Result<RealityAccept<S>, TlsError> {
    let mut capture = Capture {
        stream,
        prefix: Vec::new(),
        overflow: false,
    };
    let message = initial_client_hello(&mut capture).await;
    let Capture {
        stream,
        prefix,
        overflow,
    } = capture;
    if overflow {
        return Err(TlsError::Record(
            "REALITY initial records exceed the capture limit".into(),
        ));
    }
    let message = match message {
        Ok(message) => message,
        Err(TlsError::Io(error)) => return Err(TlsError::Io(error)),
        Err(error) if prefix.is_empty() => return Err(error),
        Err(_) => return Ok(RealityAccept::Fallback { stream, prefix }),
    };
    let Ok(hello) = ClientHello::parse(&message.body) else {
        return Ok(RealityAccept::Fallback { stream, prefix });
    };
    let Some(auth_key) = config.authenticate(&message.raw, &hello) else {
        return Ok(RealityAccept::Fallback { stream, prefix });
    };
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| {
        TlsError::Random("cannot generate a REALITY certificate signing key".into())
    })?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = signing_key.verifying_key().to_bytes();
    let key = TlsServerSigningKey::Ed25519(signing_key);
    let certificate = |client_hello: &[u8], server_hello: &[u8]| {
        let proof = certificate_hmac(&auth_key, &public)?;
        let pqv = if let Some(signing_key) = &config.pqv {
            let transcript =
                certificate_hmac_transcript(&auth_key, &public, client_hello, server_hello)?;
            Some(
                signing_key
                    .sign(&transcript)
                    .map_err(|_| TlsError::Crypto("cannot sign the REALITY transcript".into()))?,
            )
        } else {
            None
        };
        encode_certificate_chain(&[encode_leaf(
            &public,
            &proof,
            pqv.as_ref().map(|value| &value[..]),
        )])
        .map(Cow::Owned)
    };
    let (stream, info) = accept_with_certificate(
        stream,
        message.raw,
        hello,
        ServerAuthentication::Reality(&key),
        &config.alpn,
        config.require_hybrid_key_exchange,
        certificate,
    )
    .await?;
    Ok(RealityAccept::Authenticated {
        stream: Box::new(stream),
        info,
    })
}

struct Capture<S> {
    stream: S,
    prefix: Vec<u8>,
    overflow: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for Capture<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = output.filled().len();
        let read = std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, output));
        if read.is_ok() {
            let data = &output.filled()[before..];
            if self.prefix.len().saturating_add(data.len()) > CAPTURE_LIMIT {
                self.overflow = true;
                return Poll::Ready(Err(std::io::Error::other("REALITY capture limit exceeded")));
            }
            self.prefix.extend_from_slice(data);
        }
        Poll::Ready(read)
    }
}

fn encode_leaf(ed25519_public: &[u8; 32], proof: &[u8; 64], pqv: Option<&[u8]>) -> Vec<u8> {
    const ED25519_ALGORITHM: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let name = der(
        0x30,
        &der(
            0x31,
            &der(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x04, 0x03][..],
                    &der(0x0c, b"ordonnanz"),
                ]
                .concat(),
            ),
        ),
    );
    let validity = der(
        0x30,
        &[der(0x17, b"200101000000Z"), der(0x18, b"99991231235959Z")].concat(),
    );
    let mut tbs = vec![0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
    tbs.extend_from_slice(&ED25519_ALGORITHM);
    tbs.extend_from_slice(&name);
    tbs.extend_from_slice(&validity);
    tbs.extend_from_slice(&name);
    let spki = [ED25519_ALGORITHM.as_slice(), &bit_string(ed25519_public)].concat();
    tbs.extend_from_slice(&der(0x30, &spki));
    if let Some(signature) = pqv {
        let extension = [&[0x06, 0x01, 0x00][..], &der(0x04, signature)].concat();
        tbs.extend_from_slice(&der(0xa3, &der(0x30, &der(0x30, &extension))));
    }
    der(
        0x30,
        &[
            der(0x30, &tbs).as_slice(),
            &ED25519_ALGORITHM,
            &bit_string(proof),
        ]
        .concat(),
    )
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    der(0x03, &[&[0], bytes].concat())
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    if content.len() < 128 {
        encoded.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let leading_zeros = bytes.iter().take_while(|byte| **byte == 0).count();
        let length = &bytes[leading_zeros..];
        encoded.push(0x80 | length.len() as u8);
        encoded.extend_from_slice(length);
    }
    encoded.extend_from_slice(content);
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{
        FingerprintProfile, RealitySettings, TlsClientConfig, TlsKeyExchange, connect,
        hello::{ClientHelloConfig, build_client_hello},
    };
    use ordonnanz_protocols::reality::{decode_pqv, encode_pqv, x25519_public_key};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn reality_server_authenticates_the_hybrid_handshake_and_verifies_pqv() {
        let private = [0x53; 32];
        let short_id = [0x39; 8];
        let correct = MlDsa65SigningKey::from_seed(&[0x41; 32]);
        let expected_key =
            encode_pqv(&correct.verifying_key().encode()).expect("fixture verification key");
        let wrong_key = encode_pqv(
            &MlDsa65SigningKey::from_seed(&[0x42; 32])
                .verifying_key()
                .encode(),
        )
        .expect("wrong fixture verification key");
        for (server_pqv, requested_key, expected) in [
            (true, &expected_key, true),
            (true, &wrong_key, false),
            (false, &expected_key, false),
        ] {
            let mut server =
                RealityServerConfig::new(private, vec![short_id], vec!["localhost".into()])
                    .expect("REALITY server credentials");
            if server_pqv {
                server = server.with_pqv(MlDsa65SigningKey::from_seed(&[0x41; 32]));
            }
            server.require_hybrid_key_exchange = true;
            let mut client = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
                .expect("TLS client")
                .with_reality(RealitySettings {
                    public_key: x25519_public_key(&private),
                    short_id,
                    pqv: Some(decode_pqv(requested_key).expect("decoded verification key")),
                });
            client.require_hybrid_key_exchange = true;
            let (left, right) = tokio::io::duplex(64 * 1024);
            let (client_result, server_result) =
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(connect(left, &client, None), accept_reality(right, &server))
                })
                .await
                .expect("loopback handshake completed");
            if expected {
                if let Err(error) = &server_result {
                    panic!("REALITY server handshake failed: {error}");
                }
                let (_, info) =
                    client_result.expect("client verified REALITY certificate and proof");
                assert!(info.reality_pqv_verified);
                assert_eq!(info.key_exchange, TlsKeyExchange::X25519MlKem768);
                assert!(matches!(
                    server_result,
                    Ok(RealityAccept::Authenticated { .. })
                ));
            } else {
                assert!(matches!(client_result, Err(TlsError::Reality(_))));
                assert!(server_result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn fallback_preserves_initial_records_and_unread_bytes_after_the_hello() {
        let server = RealityServerConfig::new([2; 32], vec![[3; 8]], vec!["localhost".into()])
            .expect("REALITY server credentials");
        let hello = build_client_hello(
            &ClientHelloConfig {
                server_name: "localhost".into(),
                fingerprint: FingerprintProfile::Firefox,
                alpn: vec!["h2".into()],
                reality: None,
            },
            None,
        )
        .expect("ordinary ClientHello");
        let mut wire = Vec::new();
        for bytes in hello.message().chunks(173) {
            wire.extend_from_slice(&[0x16, 0x03, 0x03]);
            wire.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            wire.extend_from_slice(bytes);
        }
        let (mut client, incoming) = tokio::io::duplex(64 * 1024);
        client
            .write_all(&wire)
            .await
            .expect("fragmented ClientHello");
        client.write_all(b"unread").await.expect("subsequent bytes");
        let decision = accept_reality(incoming, &server)
            .await
            .expect("fallback decision");
        let RealityAccept::Fallback { mut stream, prefix } = decision else {
            panic!("ordinary TLS must go to fallback");
        };
        assert_eq!(prefix, wire);
        let mut remaining = [0; 6];
        stream
            .read_exact(&mut remaining)
            .await
            .expect("unread input");
        assert_eq!(&remaining, b"unread");
    }
}
