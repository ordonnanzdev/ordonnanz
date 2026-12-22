//! Resolve explicitly named listener credentials inside the operator's configured directory.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use ordonnanz_control::inbounds::{InboundTlsKeyKind, InboundTlsSettings};
use ordonnanz_core::crypto::pq::MlDsa65SigningKey;
use ordonnanz_protocols::reality::parse_short_id;
use ordonnanz_server_core::InboundSecurity;
use ordonnanz_transport::tls::{RealityServerConfig, TlsServerConfig, TlsServerSigningKey};
use zeroize::Zeroizing;

pub(crate) async fn load(
    directory: Option<&Path>,
    settings: InboundTlsSettings,
) -> anyhow::Result<InboundSecurity> {
    let directory = directory
        .ok_or_else(|| anyhow::anyhow!("TLS listener requires --tls-credentials-dir"))?
        .to_owned();
    tokio::task::spawn_blocking(move || resolve(&directory, settings)).await?
}

fn resolve(directory: &Path, settings: InboundTlsSettings) -> anyhow::Result<InboundSecurity> {
    let directory = directory
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("cannot open the TLS credential directory"))?;
    if !directory.is_dir() {
        anyhow::bail!("TLS credential location must be a directory");
    }
    match settings {
        InboundTlsSettings::Certificate {
            certificate_chain,
            signing_key,
            key_kind,
            require_hybrid,
        } => {
            if certificate_chain.is_empty() || certificate_chain.len() > 16 {
                anyhow::bail!("TLS needs a chain of one to sixteen DER certificates");
            }
            let chain = certificate_chain
                .iter()
                .map(|name| read_file(&directory, name, 32 * 1024))
                .collect::<Result<Vec<_>, _>>()?;
            let key = Zeroizing::new(read_file(&directory, &signing_key, 4096)?);
            let signing_key = match key_kind {
                InboundTlsKeyKind::Ed25519 => TlsServerSigningKey::from_ed25519_seed(seed(&key)?),
                InboundTlsKeyKind::EcdsaP256 => TlsServerSigningKey::from_p256_pkcs8(&key)?,
                InboundTlsKeyKind::MlDsa65 => TlsServerSigningKey::MlDsa65(Box::new(
                    MlDsa65SigningKey::from_seed(seed(&key)?),
                )),
            };
            let mut config = TlsServerConfig::new(&chain, signing_key)?;
            config.require_hybrid_key_exchange = require_hybrid;
            Ok(InboundSecurity::Certificate(config))
        }
        InboundTlsSettings::Reality {
            private_key,
            short_ids,
            server_names,
            fallback,
            pqv_key,
            require_hybrid,
        } => {
            let private_key = Zeroizing::new(read_file(&directory, &private_key, 32)?);
            let short_ids = short_ids
                .iter()
                .map(|id| parse_short_id(id))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| anyhow::anyhow!("invalid REALITY short ID"))?;
            let fallback = fallback
                .parse()
                .map_err(|_| anyhow::anyhow!("REALITY fallback must be a socket address"))?;
            let mut config =
                RealityServerConfig::new(*seed(&private_key)?, short_ids, server_names)?;
            config.require_hybrid_key_exchange = require_hybrid;
            if let Some(name) = pqv_key {
                let key = Zeroizing::new(read_file(&directory, &name, 32)?);
                config = config.with_pqv(MlDsa65SigningKey::from_seed(seed(&key)?));
            }
            Ok(InboundSecurity::Reality { config, fallback })
        }
    }
}

fn seed(bytes: &[u8]) -> anyhow::Result<&[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("the TLS seed or private key must contain exactly 32 bytes"))
}

fn credential_path(directory: &Path, name: &str) -> anyhow::Result<PathBuf> {
    if name.is_empty()
        || name.len() > 128
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        anyhow::bail!("invalid TLS credential file name");
    }
    let candidate = directory.join(name);
    let metadata = candidate
        .symlink_metadata()
        .map_err(|_| anyhow::anyhow!("cannot open configured TLS credential file"))?;
    if !metadata.file_type().is_file() {
        anyhow::bail!("TLS credentials must be regular files inside the credential directory");
    }
    Ok(candidate)
}

fn read_file(directory: &Path, name: &str, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    let path = credential_path(directory, name)?;
    let file = File::open(path)
        .map_err(|_| anyhow::anyhow!("cannot open configured TLS credential file"))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("cannot read configured TLS credential file"))?;
    if bytes.len() as u64 > max_bytes {
        anyhow::bail!("TLS credential file is too large");
    }
    Ok(std::mem::take(&mut *bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tls_listener_requires_the_configured_credential_directory() {
        let directory = tempfile::tempdir().expect("credential directory");
        let settings = InboundTlsSettings::Certificate {
            certificate_chain: vec!["leaf.der".into()],
            signing_key: "identity.der".into(),
            key_kind: InboundTlsKeyKind::EcdsaP256,
            require_hybrid: true,
        };
        assert!(load(None, settings.clone()).await.is_err());
        assert!(
            load(Some(directory.path()), settings.clone())
                .await
                .is_err()
        );
        std::fs::write(
            directory.path().join("leaf.der"),
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der"),
        )
        .expect("fixture certificate");
        std::fs::write(
            directory.path().join("identity.der"),
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der"),
        )
        .expect("fixture key");
        assert!(matches!(
            load(Some(directory.path()), settings).await,
            Ok(InboundSecurity::Certificate(_))
        ));
        assert!(credential_path(directory.path(), "../identity.der").is_err());
    }
}
