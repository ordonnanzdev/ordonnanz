//! TLS 1.3 hybrid key exchange over the workspace's ML-KEM and X25519 providers.

use std::cell::Cell;
use std::future::Future;
use std::sync::{Arc, OnceLock};

use ordonnanz_core::crypto::pq::{
    ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_KEY_LEN, MlKem768Key, PostQuantumError,
    ml_kem_768_encapsulate,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[allow(deprecated)] // Preserve the classical provider selected by ADR-0014.
/// Configure hybrid TLS 1.3 key exchange and keep the existing certificate algorithms.
/// When required, the hybrid group is the only permitted key exchange.
pub fn hybrid_provider(require: bool) -> Arc<CryptoProvider> {
    static CLASSICAL: OnceLock<Vec<ObservedGroup>> = OnceLock::new();
    static HYBRID: ObservedGroup = ObservedGroup(&X25519MlKem768);
    let mut provider = rustls::crypto::ring::default_provider();
    if require {
        provider.kx_groups.clear();
    } else {
        let groups = CLASSICAL.get_or_init(|| {
            provider
                .kx_groups
                .iter()
                .copied()
                .map(ObservedGroup)
                .collect()
        });
        provider.kx_groups = groups
            .iter()
            .map(|group| group as &'static dyn SupportedKxGroup)
            .collect();
    }
    provider.kx_groups.insert(0, &HYBRID);
    Arc::new(provider)
}

tokio::task_local! {
    static KEY_EXCHANGE_GROUP: Cell<Option<NamedGroup>>;
}

/// Run a single TLS connector and return the most recent completed exchange in that connector.
/// The caller uses the observation only after successful peer authentication.
pub async fn observe_key_exchange<F: Future>(connector: F) -> (F::Output, Option<NamedGroup>) {
    KEY_EXCHANGE_GROUP
        .scope(Cell::new(None), async {
            let result = connector.await;
            (result, KEY_EXCHANGE_GROUP.with(Cell::get))
        })
        .await
}

pub(crate) fn observe_key_exchange_step<T>(step: impl FnOnce() -> T) -> (T, Option<NamedGroup>) {
    KEY_EXCHANGE_GROUP.sync_scope(Cell::new(None), || {
        (step(), KEY_EXCHANGE_GROUP.with(Cell::get))
    })
}

fn record_group(group: NamedGroup) {
    let _ = KEY_EXCHANGE_GROUP.try_with(|observed| observed.set(Some(group)));
}

#[derive(Debug)]
struct ObservedGroup(&'static dyn SupportedKxGroup);

impl SupportedKxGroup for ObservedGroup {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.0.usable_for_version(version)
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ObservedExchange(self.0.start()?)))
    }

    fn start_and_complete(&self, peer_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let completed = self.0.start_and_complete(peer_share)?;
        record_group(completed.group);
        Ok(completed)
    }
}

struct ObservedExchange(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for ObservedExchange {
    fn group(&self) -> NamedGroup {
        self.0.group()
    }
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn complete(self: Box<Self>, peer_share: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.0.group();
        let shared = self.0.complete(peer_share)?;
        record_group(group);
        Ok(shared)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_share: &[u8],
        version: &rustls::SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        let group = self.0.group();
        let shared = self.0.complete_for_tls_version(peer_share, version)?;
        record_group(group);
        Ok(shared)
    }
}

#[derive(Debug)]
struct X25519MlKem768;

/// Complete one of the custom TLS server's supported key exchanges using workspace primitives.
pub(crate) fn complete_server_key_exchange(
    group: NamedGroup,
    peer_share: &[u8],
) -> Result<CompletedKeyExchange, Error> {
    match group {
        NamedGroup::X25519MLKEM768 => X25519MlKem768.start_and_complete(peer_share),
        NamedGroup::X25519 => {
            let peer: [u8; 32] = peer_share
                .try_into()
                .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
            let key = generate_x25519()?;
            let shared = x25519_secret(&key, PublicKey::from(peer))?;
            Ok(CompletedKeyExchange {
                group,
                pub_key: PublicKey::from(&key).as_bytes().to_vec(),
                secret: SharedSecret::from(shared.as_bytes().as_slice()),
            })
        }
        _ => Err(Error::General(
            "unsupported TLS server key exchange group".into(),
        )),
    }
}

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let kem = MlKem768Key::generate().map_err(kem_error)?;
        let x25519 = generate_x25519()?;
        let mut share = Vec::from(kem.public_key());
        share.extend_from_slice(PublicKey::from(&x25519).as_bytes());
        Ok(Box::new(ClientShare { kem, x25519, share }))
    }

    fn start_and_complete(&self, peer_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (kem_public, x25519_public) = parse_share(peer_share, ML_KEM_768_PUBLIC_KEY_LEN)?;
        let x25519 = generate_x25519()?;
        let classical = x25519_secret(&x25519, x25519_public)?;
        let (ciphertext, kem) = ml_kem_768_encapsulate(kem_public).map_err(kem_error)?;
        let mut share = Vec::from(ciphertext);
        share.extend_from_slice(PublicKey::from(&x25519).as_bytes());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share,
            secret: combine(kem.expose(), classical.as_bytes()),
        })
    }
}

struct ClientShare {
    kem: MlKem768Key,
    x25519: StaticSecret,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ClientShare {
    fn complete(self: Box<Self>, peer_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, x25519_public) = parse_share(peer_share, ML_KEM_768_CIPHERTEXT_LEN)?;
        let classical = x25519_secret(&self.x25519, x25519_public)?;
        let kem = self.kem.decapsulate(ciphertext).map_err(kem_error)?;
        Ok(combine(kem.expose(), classical.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

fn generate_x25519() -> Result<StaticSecret, Error> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(StaticSecret::from(*seed))
}

fn parse_share(share: &[u8], kem_len: usize) -> Result<(&[u8], PublicKey), Error> {
    let (kem, x25519) = share
        .split_at_checked(kem_len)
        .ok_or(PeerMisbehaved::InvalidKeyShare)?;
    let x25519: [u8; 32] = x25519
        .try_into()
        .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
    Ok((kem, PublicKey::from(x25519)))
}

fn x25519_secret(
    secret: &StaticSecret,
    peer: PublicKey,
) -> Result<x25519_dalek::SharedSecret, Error> {
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    Ok(shared)
}

fn combine(kem: &[u8], classical: &[u8; 32]) -> SharedSecret {
    let mut secret = Vec::with_capacity(kem.len() + classical.len());
    secret.extend_from_slice(kem);
    secret.extend_from_slice(classical);
    SharedSecret::from(secret)
}

fn kem_error(error: PostQuantumError) -> Error {
    match error {
        PostQuantumError::Random => Error::FailedToGetRandomBytes,
        _ => PeerMisbehaved::InvalidKeyShare.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_exchange_refuses_malformed_and_noncontributory_shares() {
        let expected = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        for invalid in [
            vec![0; ML_KEM_768_PUBLIC_KEY_LEN],
            vec![0; ML_KEM_768_PUBLIC_KEY_LEN + 32],
        ] {
            assert!(
                matches!(X25519MlKem768.start_and_complete(&invalid), Err(error) if error == expected)
            );
        }
        for invalid in [
            vec![0; ML_KEM_768_CIPHERTEXT_LEN],
            vec![0; ML_KEM_768_CIPHERTEXT_LEN + 32],
        ] {
            let client = X25519MlKem768.start().expect("client key share");
            assert!(matches!(client.complete(&invalid), Err(error) if error == expected));
        }
    }
}
