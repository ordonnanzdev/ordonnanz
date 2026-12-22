//! TLS 1.3 acceptor with configured server credentials and bounded message lengths.
//! Return an application stream only after the client Finished authenticates the transcript.

use std::borrow::Cow;
use std::collections::BTreeSet;

use ed25519_dalek::Signer as _;
use ordonnanz_core::crypto::pq::MlDsa65SigningKey;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::pkcs8::DecodePrivateKey;
use rustls::{NamedGroup, crypto::CompletedKeyExchange};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::rustls_provider::complete_server_key_exchange;

use super::handshake::{
    CertificatePublicKey, HS_CERTIFICATE, HS_CERTIFICATE_VERIFY, HS_ENCRYPTED_EXTENSIONS,
    HS_FINISHED, HS_SERVER_HELLO, HandshakeMessage, RECORD_CCS, RECORD_HANDSHAKE,
    SIG_ECDSA_SECP256R1_SHA256, SIG_ED25519, TlsKeyExchange, certificate_verify_content,
    encode_handshake_message, parse_certificate, read_encrypted_handshake_message,
    read_plaintext_handshake_message, sign_mldsa65_server_certificate_verify,
    write_encrypted_record, write_plaintext_handshake, write_record,
};
use super::hello::{
    GROUP_X25519, GROUP_X25519_MLKEM768, SIG_ML_DSA_65, VERSION_TLS12, VERSION_TLS13,
};
use super::keys::{
    CipherSuite, MAX_PLAINTEXT_LEN, TrafficKeys, derive_application_secrets,
    derive_handshake_secrets, finished_verify_data,
};
use super::{TlsClientStream, TlsError, validate_server_name};

const HS_CLIENT_HELLO: u8 = 1;
const MAX_CERTIFICATE_CHAIN: usize = 512 * 1024;
const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_EARLY_DATA: u16 = 42;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;

/// Private signing credential used in the TLS 1.3 CertificateVerify message.
pub enum TlsServerSigningKey {
    /// Ed25519 signing key.
    Ed25519(ed25519_dalek::SigningKey),
    /// ECDSA P-256 signing key.
    EcdsaP256(P256SigningKey),
    /// ML-DSA-65 signing key.
    MlDsa65(Box<MlDsa65SigningKey>),
}

impl TlsServerSigningKey {
    /// Load an Ed25519 signing credential from its 32-byte seed.
    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Self {
        Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// Load a P-256 signing credential from PKCS#8 DER.
    ///
    /// # Errors
    /// Refuses malformed PKCS#8 or keys for other curves.
    pub fn from_p256_pkcs8(bytes: &[u8]) -> Result<Self, TlsError> {
        let key = p256::SecretKey::from_pkcs8_der(bytes)
            .map_err(|_| certificate_error("invalid P-256 PKCS#8 signing key"))?;
        Ok(Self::EcdsaP256(key.into()))
    }

    fn scheme(&self) -> u16 {
        match self {
            Self::Ed25519(_) => SIG_ED25519,
            Self::EcdsaP256(_) => SIG_ECDSA_SECP256R1_SHA256,
            Self::MlDsa65(_) => SIG_ML_DSA_65,
        }
    }

    fn matches(&self, key: &CertificatePublicKey) -> bool {
        match (self, key) {
            (Self::Ed25519(private), CertificatePublicKey::Ed25519(public)) => {
                private.verifying_key().as_bytes() == public
            }
            (Self::EcdsaP256(private), CertificatePublicKey::EcdsaP256(public)) => {
                P256VerifyingKey::from_sec1_bytes(public)
                    .is_ok_and(|public| &public == private.verifying_key())
            }
            (Self::MlDsa65(private), CertificatePublicKey::MlDsa65(public)) => {
                private.verifying_key().encode() == public.encode()
            }
            _ => false,
        }
    }

    fn sign(&self, transcript_hash: &[u8]) -> Result<Vec<u8>, TlsError> {
        let content = certificate_verify_content(transcript_hash);
        match self {
            Self::Ed25519(key) => Ok(key.sign(&content).to_bytes().to_vec()),
            Self::EcdsaP256(key) => {
                let signature: P256Signature = key.sign(&content);
                Ok(signature.to_der().as_bytes().to_vec())
            }
            Self::MlDsa65(key) => {
                Ok(sign_mldsa65_server_certificate_verify(key, transcript_hash)?.to_vec())
            }
        }
    }
}

/// Server identity and TLS 1.3 handshake policy.
pub struct TlsServerConfig {
    certificate_message: Vec<u8>,
    signing_key: TlsServerSigningKey,
    alpn: Vec<String>,
    /// Require X25519MLKEM768 during this listener's TLS handshake.
    pub require_hybrid_key_exchange: bool,
}

impl TlsServerConfig {
    /// Configure a leaf-first DER certificate chain and its signing credential.
    ///
    /// # Errors
    /// Refuses oversized chains, malformed leaf certificates and mismatched private keys.
    pub fn new(
        certificate_chain: &[Vec<u8>],
        signing_key: TlsServerSigningKey,
    ) -> Result<Self, TlsError> {
        let leaf = certificate_chain
            .first()
            .ok_or_else(|| certificate_error("a TLS leaf certificate is required"))?;
        let certificate_message = encode_certificate_chain(certificate_chain)?;
        if !signing_key.matches(&parse_certificate(leaf)?.public_key) {
            return Err(certificate_error(
                "the server certificate does not match the signing key",
            ));
        }
        Ok(Self {
            certificate_message,
            signing_key,
            alpn: Vec::new(),
            require_hybrid_key_exchange: false,
        })
    }

    /// Require one of these ALPN identifiers in server preference order.
    /// An empty list leaves ALPN unnegotiated.
    ///
    /// # Errors
    /// Refuses invalid or overlong protocol identifiers.
    pub fn with_alpn(mut self, alpn: Vec<String>) -> Result<Self, TlsError> {
        validate_alpn(&alpn)?;
        self.alpn = alpn;
        Ok(self)
    }
}

pub(super) fn validate_alpn(alpn: &[String]) -> Result<(), TlsError> {
    if alpn.iter().any(|id| {
        id.is_empty() || id.len() > 255 || !id.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    }) {
        return Err(TlsError::InvalidAlpn);
    }
    Ok(())
}

pub(super) fn encode_certificate_chain(certificate_chain: &[Vec<u8>]) -> Result<Vec<u8>, TlsError> {
    let mut size = 0usize;
    for certificate in certificate_chain {
        size = size.saturating_add(certificate.len()).saturating_add(5);
        if certificate.is_empty() || size > MAX_CERTIFICATE_CHAIN {
            return Err(certificate_error("invalid TLS certificate chain length"));
        }
    }
    let mut body = Vec::with_capacity(4 + size);
    body.push(0);
    put_u24(&mut body, size)?;
    for certificate in certificate_chain {
        put_u24(&mut body, certificate.len())?;
        body.extend_from_slice(certificate);
        body.extend_from_slice(&[0, 0]);
    }
    encode_handshake_message(HS_CERTIFICATE, &body)
}

/// Authenticated negotiation details from the server's view of a TLS 1.3 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerSessionInfo {
    /// Cipher suite selected from the client's offer.
    pub cipher_suite: u16,
    /// Key exchange completed and bound to the transcript.
    pub key_exchange: TlsKeyExchange,
    /// Signature scheme used to prove possession of the server key.
    pub certificate_verify_scheme: u16,
    /// Negotiated ALPN identifier, when configured.
    pub alpn: Option<String>,
    /// DNS name requested by the client through SNI.
    pub server_name: Option<String>,
}

/// An established server-side TLS 1.3 stream.
pub type TlsServerStream<S> = TlsClientStream<S>;

/// Accept a TLS 1.3 handshake using the configured server identity.
///
/// # Errors
/// Refuses invalid messages, unsupported choices, unverified Finished messages and I/O errors.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    config: &TlsServerConfig,
) -> Result<(TlsServerStream<S>, TlsServerSessionInfo), TlsError> {
    let message = initial_client_hello(&mut stream).await?;
    let hello = ClientHello::parse(&message.body)?;
    accept_with_certificate(
        stream,
        message.raw,
        hello,
        ServerAuthentication::Certificate(&config.signing_key),
        &config.alpn,
        config.require_hybrid_key_exchange,
        |_, _| Ok(Cow::Borrowed(config.certificate_message.as_slice())),
    )
    .await
}

pub(super) async fn initial_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<HandshakeMessage, TlsError> {
    let mut pending = Vec::new();
    let message = read_plaintext_handshake_message(stream, &mut pending).await?;
    if message.kind != HS_CLIENT_HELLO || !pending.is_empty() {
        return Err(malformed("expected exactly one initial ClientHello"));
    }
    Ok(message)
}

pub(super) enum ServerAuthentication<'a> {
    Certificate(&'a TlsServerSigningKey),
    Reality(&'a TlsServerSigningKey),
}

pub(super) async fn accept_with_certificate<'a, S, F>(
    mut stream: S,
    client_hello: Vec<u8>,
    hello: ClientHello<'_>,
    authentication: ServerAuthentication<'_>,
    alpn: &[String],
    require_hybrid: bool,
    certificate: F,
) -> Result<(TlsServerStream<S>, TlsServerSessionInfo), TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&[u8], &[u8]) -> Result<Cow<'a, [u8]>, TlsError>,
{
    let cipher = hello
        .ciphers
        .iter()
        .copied()
        .find_map(CipherSuite::from_id)
        .ok_or_else(|| unsupported("a mutually supported TLS 1.3 cipher suite is required"))?;
    let (signing_key, reality) = match authentication {
        ServerAuthentication::Certificate(key) => (key, false),
        ServerAuthentication::Reality(key) => (key, true),
    };
    let scheme = signing_key.scheme();
    // REALITY uses Ed25519 with browser-shaped clients that omit the signature scheme.
    // The sealed session ID authenticates the client before this exception applies.
    if !(hello.schemes.contains(&scheme) || (reality && scheme == SIG_ED25519)) {
        return Err(unsupported(
            "the client did not offer the server certificate signature scheme",
        ));
    }
    let alpn = select_alpn(alpn, &hello.alpn)?;
    let (key_exchange, exchange) = accept_key_exchange(&hello, require_hybrid)?;
    let server_hello = encode_server_hello(hello.session_id, cipher, &exchange)?;
    let certificate_message = certificate(&client_hello, &server_hello)?;
    write_plaintext_handshake(&mut stream, &server_hello).await?;
    if !hello.session_id.is_empty() {
        write_record(&mut stream, RECORD_CCS, VERSION_TLS12, &[1]).await?;
    }
    let mut transcript = client_hello;
    transcript.extend_from_slice(&server_hello);
    let hash = cipher.hash();
    let secrets = derive_handshake_secrets(
        hash,
        exchange.secret.secret_bytes(),
        &hash.digest(&[&transcript]),
    )?;
    drop(exchange);
    let mut write_keys = TrafficKeys::derive(hash, cipher, &secrets.server_handshake_secret)?;
    let mut read_keys = TrafficKeys::derive(hash, cipher, &secrets.client_handshake_secret)?;

    let extensions = encode_encrypted_extensions(alpn.as_deref())?;
    transcript.extend_from_slice(&extensions);
    transcript.extend_from_slice(&certificate_message);
    let signature = signing_key.sign(&hash.digest(&[&transcript]))?;
    let mut verify_body = scheme.to_be_bytes().to_vec();
    put_vector16(&mut verify_body, &signature)?;
    let verify = encode_handshake_message(HS_CERTIFICATE_VERIFY, &verify_body)?;
    transcript.extend_from_slice(&verify);
    let finished = encode_handshake_message(
        HS_FINISHED,
        &finished_verify_data(
            hash,
            &secrets.server_handshake_secret,
            &hash.digest(&[&transcript]),
        )?,
    )?;
    transcript.extend_from_slice(&finished);
    for message in [
        &extensions[..],
        certificate_message.as_ref(),
        &verify,
        &finished,
    ] {
        for chunk in message.chunks(MAX_PLAINTEXT_LEN) {
            write_encrypted_record(&mut stream, &mut write_keys, RECORD_HANDSHAKE, chunk).await?;
        }
    }
    stream.flush().await?;

    let application_hash = hash.digest(&[&transcript]);
    let mut pending = Vec::new();
    let client_finished =
        read_encrypted_handshake_message(&mut stream, &mut read_keys, &mut pending).await?;
    if client_finished.kind != HS_FINISHED || !pending.is_empty() {
        return Err(malformed("expected only the client Finished message"));
    }
    let expected = finished_verify_data(hash, &secrets.client_handshake_secret, &application_hash)?;
    if !bool::from(expected.as_slice().ct_eq(&client_finished.body)) {
        return Err(TlsError::FinishedMismatch);
    }
    let (client_key, server_key) =
        derive_application_secrets(hash, &secrets.master_secret, &application_hash)?;
    let read = TrafficKeys::derive(hash, cipher, &client_key)?;
    let write = TrafficKeys::derive(hash, cipher, &server_key)?;
    let info = TlsServerSessionInfo {
        cipher_suite: cipher.id(),
        key_exchange,
        certificate_verify_scheme: scheme,
        alpn,
        server_name: hello.server_name,
    };
    Ok((TlsClientStream::new_server(stream, read, write), info))
}

fn select_alpn(preferred: &[String], offered: &[&[u8]]) -> Result<Option<String>, TlsError> {
    if preferred.is_empty() {
        return Ok(None);
    }
    preferred
        .iter()
        .find(|id| offered.contains(&id.as_bytes()))
        .cloned()
        .map(Some)
        .ok_or(TlsError::InvalidAlpn)
}

fn accept_key_exchange(
    hello: &ClientHello<'_>,
    require: bool,
) -> Result<(TlsKeyExchange, CompletedKeyExchange), TlsError> {
    let (exchange, group, share) = match (hello.hybrid, hello.classical) {
        (Some(share), _) => (
            TlsKeyExchange::X25519MlKem768,
            NamedGroup::X25519MLKEM768,
            share,
        ),
        (None, _) if require => return Err(TlsError::HybridKeyExchangeRequired),
        (None, Some(share)) => (TlsKeyExchange::X25519, NamedGroup::X25519, share),
        (None, None) => return Err(unsupported("the client did not send a supported key share")),
    };
    let completed = complete_server_key_exchange(group, share)
        .map_err(|_| TlsError::Crypto("failed to complete the selected TLS key share".into()))?;
    Ok((exchange, completed))
}

fn encode_server_hello(
    session_id: &[u8],
    cipher: CipherSuite,
    exchange: &CompletedKeyExchange,
) -> Result<Vec<u8>, TlsError> {
    let mut random = [0; 32];
    getrandom::fill(&mut random)
        .map_err(|_| TlsError::Random("cannot generate ServerHello randomness".into()))?;
    let mut body = VERSION_TLS12.to_be_bytes().to_vec();
    body.extend_from_slice(&random);
    body.push(
        u8::try_from(session_id.len()).map_err(|_| malformed("invalid ClientHello session ID"))?,
    );
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher.id().to_be_bytes());
    body.push(0);
    let mut extensions = Vec::new();
    put_extension(
        &mut extensions,
        EXT_SUPPORTED_VERSIONS,
        &VERSION_TLS13.to_be_bytes(),
    )?;
    let mut key_share = u16::from(exchange.group).to_be_bytes().to_vec();
    put_vector16(&mut key_share, &exchange.pub_key)?;
    put_extension(&mut extensions, EXT_KEY_SHARE, &key_share)?;
    put_vector16(&mut body, &extensions)?;
    encode_handshake_message(HS_SERVER_HELLO, &body)
}

fn encode_encrypted_extensions(alpn: Option<&str>) -> Result<Vec<u8>, TlsError> {
    let mut extensions = Vec::new();
    if let Some(alpn) = alpn {
        let mut id = vec![u8::try_from(alpn.len()).map_err(|_| TlsError::InvalidAlpn)?];
        id.extend_from_slice(alpn.as_bytes());
        let mut list = Vec::new();
        put_vector16(&mut list, &id)?;
        put_extension(&mut extensions, EXT_ALPN, &list)?;
    }
    let mut body = Vec::new();
    put_vector16(&mut body, &extensions)?;
    encode_handshake_message(HS_ENCRYPTED_EXTENSIONS, &body)
}

fn put_extension(output: &mut Vec<u8>, kind: u16, body: &[u8]) -> Result<(), TlsError> {
    output.extend_from_slice(&kind.to_be_bytes());
    put_vector16(output, body)
}

fn put_vector16(output: &mut Vec<u8>, body: &[u8]) -> Result<(), TlsError> {
    let len = u16::try_from(body.len()).map_err(|_| TlsError::HelloTooLarge)?;
    output.extend_from_slice(&len.to_be_bytes());
    output.extend_from_slice(body);
    Ok(())
}

fn put_u24(output: &mut Vec<u8>, len: usize) -> Result<(), TlsError> {
    let len = u32::try_from(len)
        .ok()
        .filter(|len| *len < 1 << 24)
        .ok_or(TlsError::HelloTooLarge)?;
    output.extend_from_slice(&len.to_be_bytes()[1..]);
    Ok(())
}

pub(super) struct ClientHello<'a> {
    pub(super) random: &'a [u8; 32],
    session_id: &'a [u8],
    ciphers: Vec<u16>,
    schemes: Vec<u16>,
    groups: Vec<u16>,
    pub(super) hybrid: Option<&'a [u8]>,
    pub(super) classical: Option<&'a [u8]>,
    alpn: Vec<&'a [u8]>,
    pub(super) server_name: Option<String>,
}

impl<'a> ClientHello<'a> {
    pub(super) fn parse(body: &'a [u8]) -> Result<Self, TlsError> {
        let mut body = Input(body);
        if body.u16()? != VERSION_TLS12 {
            return Err(malformed("invalid ClientHello legacy version"));
        }
        let random = body
            .take(32)?
            .try_into()
            .map_err(|_| malformed("invalid ClientHello random"))?;
        let session_id = body.vector8()?;
        let ciphers = ids(body.vector16()?)?;
        if session_id.len() > 32 || ciphers.is_empty() || body.vector8()? != [0] {
            return Err(malformed(
                "invalid ClientHello session ID, ciphers or compression methods",
            ));
        }
        let mut extensions = Input(body.vector16()?);
        body.finish()?;
        let mut hello = Self {
            random,
            session_id,
            ciphers,
            schemes: Vec::new(),
            groups: Vec::new(),
            hybrid: None,
            classical: None,
            alpn: Vec::new(),
            server_name: None,
        };
        let mut seen = BTreeSet::new();
        let mut tls13 = false;
        while !extensions.0.is_empty() {
            let kind = extensions.u16()?;
            let mut value = Input(extensions.vector16()?);
            if !seen.insert(kind) {
                return Err(malformed("duplicate ClientHello extension"));
            }
            match kind {
                EXT_SUPPORTED_VERSIONS => tls13 = ids(value.vector8()?)?.contains(&VERSION_TLS13),
                EXT_SUPPORTED_GROUPS => hello.groups = ids(value.vector16()?)?,
                EXT_SIGNATURE_ALGORITHMS => hello.schemes = ids(value.vector16()?)?,
                EXT_KEY_SHARE => hello.parse_shares(value.vector16()?)?,
                EXT_SERVER_NAME => hello.server_name = Some(parse_sni(value.vector16()?)?),
                EXT_ALPN => hello.alpn = parse_alpn(value.vector16()?)?,
                EXT_EARLY_DATA => return Err(unsupported("TLS early data is disabled")),
                _ => continue,
            }
            value.finish()?;
        }
        if !tls13 {
            return Err(unsupported("TLS 1.3 must be offered by the client"));
        }
        if (hello.hybrid.is_some() && !hello.groups.contains(&GROUP_X25519_MLKEM768))
            || (hello.classical.is_some() && !hello.groups.contains(&GROUP_X25519))
        {
            return Err(malformed(
                "the client's key share group was absent from supported_groups",
            ));
        }
        Ok(hello)
    }

    fn parse_shares(&mut self, shares: &'a [u8]) -> Result<(), TlsError> {
        let mut shares = Input(shares);
        let mut seen = BTreeSet::new();
        while !shares.0.is_empty() {
            let group = shares.u16()?;
            let share = shares.vector16()?;
            if share.is_empty() || !seen.insert(group) {
                return Err(malformed("invalid or duplicate ClientHello key share"));
            }
            match group {
                GROUP_X25519_MLKEM768 => self.hybrid = Some(share),
                GROUP_X25519 => self.classical = Some(share),
                _ => {}
            }
        }
        Ok(())
    }
}

fn parse_sni(body: &[u8]) -> Result<String, TlsError> {
    let mut entry = Input(body);
    if entry.take(1)? != [0] {
        return Err(TlsError::InvalidServerName);
    }
    let name = std::str::from_utf8(entry.vector16()?).map_err(|_| TlsError::InvalidServerName)?;
    entry.finish()?;
    validate_server_name(name)?;
    Ok(name.to_owned())
}

fn parse_alpn(body: &[u8]) -> Result<Vec<&[u8]>, TlsError> {
    let mut input = Input(body);
    let mut result = Vec::new();
    while !input.0.is_empty() {
        let id = input.vector8()?;
        if id.is_empty() {
            return Err(TlsError::InvalidAlpn);
        }
        result.push(id);
    }
    if result.is_empty() {
        return Err(TlsError::InvalidAlpn);
    }
    Ok(result)
}

fn ids(bytes: &[u8]) -> Result<Vec<u16>, TlsError> {
    let ids = bytes.chunks_exact(2);
    if !ids.remainder().is_empty() {
        return Err(malformed(
            "unexpected ClientHello algorithm identifier length",
        ));
    }
    Ok(ids
        .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
        .collect())
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], TlsError> {
        let (prefix, rest) = self
            .0
            .split_at_checked(length)
            .ok_or_else(|| malformed("truncated ClientHello"))?;
        self.0 = rest;
        Ok(prefix)
    }

    fn u16(&mut self) -> Result<u16, TlsError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vector8(&mut self) -> Result<&'a [u8], TlsError> {
        let len = usize::from(self.take(1)?[0]);
        self.take(len)
    }

    fn vector16(&mut self) -> Result<&'a [u8], TlsError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn finish(self) -> Result<(), TlsError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed("trailing bytes in ClientHello field"))
        }
    }
}

fn malformed(message: &str) -> TlsError {
    TlsError::Malformed(message.into())
}

fn unsupported(message: &str) -> TlsError {
    TlsError::Unsupported(message.into())
}

fn certificate_error(message: &str) -> TlsError {
    TlsError::Certificate(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::handshake::tests::mldsa65_leaf;
    use crate::tls::hello::{ClientHelloConfig, FingerprintProfile, build_client_hello};
    use crate::tls::{PinnedCertificateVerifier, TlsClientConfig, connect};
    use p256::pkcs8::DecodePrivateKey;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    const CERTIFICATE: &[u8] =
        include_bytes!("../../../../tests/fixtures/transports/quic/localhost.cert.der");
    const PRIVATE_KEY: &[u8] =
        include_bytes!("../../../../tests/fixtures/transports/quic/localhost.key.der");

    #[tokio::test]
    async fn tls_server_accepts_hybrid_mldsa65_and_refuses_a_wrong_client_pin() {
        let key = MlDsa65SigningKey::from_seed(&[61; 32]);
        let cert = mldsa65_leaf(&key.verifying_key().encode(), &[]);
        let mut server = TlsServerConfig::new(
            std::slice::from_ref(&cert),
            TlsServerSigningKey::MlDsa65(Box::new(key)),
        )
        .expect("matching certificate and key")
        .with_alpn(vec!["ordonnanz".into()])
        .expect("server ALPN");
        server.require_hybrid_key_exchange = true;
        for expected in [true, false] {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let pin = if expected {
                PinnedCertificateVerifier::new(cert.clone())
            } else {
                PinnedCertificateVerifier::from_sha256([0; 32])
            };
            let mut client = TlsClientConfig::new("localhost", FingerprintProfile::Chrome)
                .expect("client SNI")
                .with_alpn(["ordonnanz".to_string()])
                .expect("client ALPN")
                .with_verifier(Arc::new(pin));
            client.require_hybrid_key_exchange = true;
            let (connected, accepted) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connect(client_io, &client, None),
                    accept(server_io, &server)
                )
            })
            .await
            .expect("loopback handshake completed");
            if expected {
                let (mut client, client_info) = connected.expect("client accepted server proof");
                let (mut server, server_info) = accepted.expect("server verified client Finished");
                assert_eq!(server_info.key_exchange, TlsKeyExchange::X25519MlKem768);
                assert_eq!(server_info.key_exchange, client_info.key_exchange);
                assert_eq!(server_info.alpn.as_deref(), Some("ordonnanz"));
                assert_eq!(server_info.server_name.as_deref(), Some("localhost"));
                assert_eq!(server_info.certificate_verify_scheme, SIG_ML_DSA_65);
                assert_eq!(client_info.certificate_verify_scheme, SIG_ML_DSA_65);
                client.write_all(b"request").await.expect("client payload");
                client.flush().await.expect("client flush");
                let mut payload = [0; 7];
                server.read_exact(&mut payload).await.expect("server read");
                assert_eq!(&payload, b"request");
                server.write_all(b"reply").await.expect("server payload");
                server.shutdown().await.expect("server TLS close");
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.expect("client close");
                assert_eq!(&reply, b"reply");
            } else {
                assert!(matches!(connected, Err(TlsError::Certificate(_))));
                assert!(accepted.is_err());
            }
        }
    }

    #[tokio::test]
    async fn openssl_classical_client_can_use_warn_and_cannot_use_require() {
        let directory = tempfile::tempdir().expect("fixture directory");
        let ca_path = directory.path().join("ca.pem");
        let converted = tokio::process::Command::new("openssl")
            .args([
                "x509",
                "-inform",
                "DER",
                "-in",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/transports/quic/ca.cert.der"
                ),
                "-outform",
                "PEM",
            ])
            .output()
            .await
            .expect("convert fixture trust anchor");
        assert!(converted.status.success());
        std::fs::write(&ca_path, converted.stdout).expect("write fixture trust anchor");
        for require in [false, true] {
            let key = p256::SecretKey::from_pkcs8_der(PRIVATE_KEY).expect("fixture P-256 key");
            let mut config = TlsServerConfig::new(
                &[CERTIFICATE.to_vec()],
                TlsServerSigningKey::EcdsaP256(P256SigningKey::from(key)),
            )
            .expect("matching certificate and key");
            config.require_hybrid_key_exchange = require;
            let endpoint = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback listener");
            let address = endpoint.local_addr().expect("assigned address");
            let ca_path = ca_path.clone();
            let peer = tokio::spawn(async move {
                let mut child = tokio::process::Command::new("openssl")
                    .args([
                        "s_client",
                        "-connect",
                        &address.to_string(),
                        "-tls1_3",
                        "-groups",
                        "X25519",
                        "-verify_return_error",
                        "-verify_hostname",
                        "localhost",
                        "-servername",
                        "localhost",
                        "-CAfile",
                        ca_path.to_str().expect("CA path"),
                        "-quiet",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .expect("OpenSSL TLS client");
                child
                    .stdin
                    .as_mut()
                    .expect("OpenSSL stdin")
                    .write_all(b"request")
                    .await
                    .expect("client payload");
                child.wait_with_output().await.expect("OpenSSL result")
            });
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let (tcp, _) = endpoint.accept().await.expect("OpenSSL TCP accepted");
                accept(tcp, &config).await
            })
            .await
            .expect("loopback handshake completed");
            if require {
                assert!(matches!(result, Err(TlsError::HybridKeyExchangeRequired)));
            } else {
                let (mut stream, info) = result.expect("classical TLS connection");
                assert_eq!(info.key_exchange, TlsKeyExchange::X25519);
                let mut bytes = [0; 7];
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut bytes))
                    .await
                    .expect("OpenSSL request arrived")
                    .expect("read OpenSSL request");
                assert_eq!(&bytes, b"request");
                stream.write_all(b"reply").await.expect("server reply");
                stream.shutdown().await.expect("TLS close");
            }
            let outcome = tokio::time::timeout(Duration::from_secs(5), peer)
                .await
                .expect("OpenSSL completed")
                .expect("OpenSSL task");
            assert_eq!(
                outcome.status.success(),
                !require,
                "{}",
                String::from_utf8_lossy(&outcome.stderr)
            );
            if !require {
                assert_eq!(&outcome.stdout, b"reply");
            }
        }
    }

    #[test]
    fn client_hello_bounds_and_wrong_server_key_are_refused() {
        let hello = build_client_hello(
            &ClientHelloConfig {
                server_name: "localhost".into(),
                fingerprint: FingerprintProfile::Firefox,
                alpn: vec!["ordonnanz".into()],
                reality: None,
            },
            None,
        )
        .expect("fixture ClientHello");
        let message = hello.message();
        assert!(ClientHello::parse(&message[4..]).is_ok());
        for end in [0, 3, 37, 100, message.len() - 5] {
            assert!(ClientHello::parse(&message[4..][..end]).is_err());
        }
        let key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
        assert!(matches!(
            TlsServerConfig::new(&[CERTIFICATE.to_vec()], TlsServerSigningKey::Ed25519(key)),
            Err(TlsError::Certificate(_))
        ));
    }
}
