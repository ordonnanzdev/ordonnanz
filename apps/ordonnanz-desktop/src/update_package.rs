//! Private streaming update storage. A failed transfer never yields a usable package.

use std::io::{Read as _, Seek as _, Write as _};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};

use crate::updater::{UpdateManifest, https_url, verify_artifact_digest};

/// Maximum size of one staged desktop release package.
pub(crate) const MAX_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024;

/// The verified package held open for a later installer.
pub(crate) struct StagedUpdate {
    pub(crate) offer_id: String,
    pub(crate) receipt: StageReceipt,
    package: tokio::fs::File,
    manifest: UpdateManifest,
}

/// Receipt for a fully downloaded and verified package.
#[derive(Clone, Serialize)]
pub struct StageReceipt {
    /// Version of the verified package.
    pub(crate) version: String,
    /// Size of the staged package in bytes.
    bytes: u64,
}

impl StagedUpdate {
    #[cfg(windows)]
    pub(crate) fn signed_digest(&self) -> String {
        self.manifest.sha256.clone()
    }

    /// Save a fresh verified copy of this package without replacing an existing file.
    pub(crate) async fn save_installer(
        &self,
        directory: &Path,
        os: &str,
        arch: &str,
    ) -> Result<String, &'static str> {
        let filename = installer_name(&self.manifest, os, arch)?;
        let mut package = self
            .package
            .try_clone()
            .await
            .map_err(|_| "Could not read the staged update.")?
            .into_std()
            .await;
        let manifest = self.manifest.clone();
        let directory = directory.to_path_buf();
        let expected_size = self.receipt.bytes;
        tokio::task::spawn_blocking(move || {
            package
                .rewind()
                .map_err(|_| "Could not read the staged update.")?;
            let mut output = tempfile::NamedTempFile::new_in(&directory)
                .map_err(|_| "Could not create an installer in Downloads.")?;
            let mut digest = Sha256::new();
            let mut copied = 0_u64;
            let mut buffer = [0; 64 * 1024];
            loop {
                let count = package
                    .read(&mut buffer)
                    .map_err(|_| "Could not read the staged update.")?;
                if count == 0 {
                    break;
                }
                copied += count as u64;
                if copied > expected_size {
                    return Err("The staged update did not match the verified package.");
                }
                let chunk = &buffer[..count];
                digest.update(chunk);
                output
                    .write_all(chunk)
                    .map_err(|_| "Could not write the installer.")?;
            }
            if copied != expected_size
                || verify_artifact_digest(&manifest, &digest.finalize()).is_err()
            {
                return Err("The staged update did not match the verified package.");
            }
            output
                .as_file()
                .sync_all()
                .map_err(|_| "Could not finish saving the installer.")?;
            output
                .persist_noclobber(directory.join(&filename))
                .map_err(|error| {
                    if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                        "This installer already exists in Downloads."
                    } else {
                        "Could not save the installer in Downloads."
                    }
                })?;
            Ok(filename)
        })
        .await
        .map_err(|_| "Could not save the installer.")?
    }
}

fn installer_name(manifest: &UpdateManifest, os: &str, arch: &str) -> Result<String, &'static str> {
    const UNSUPPORTED: &str =
        "The release does not provide a supported installer for this platform.";
    let mut target_parts = manifest.target.split('-');
    if target_parts.next() != Some(os) || target_parts.next() != Some(arch) {
        return Err(UNSUPPORTED);
    }
    let target_format = target_parts.next();
    if target_parts.next().is_some() {
        return Err(UNSUPPORTED);
    }
    let url = https_url(&manifest.url).ok_or(UNSUPPORTED)?;
    let path = url.path().to_ascii_lowercase();
    let formats: &[&str] = match os {
        "linux" => &["deb", "rpm", "apk", "pkg.tar.zst", "appimage"],
        "macos" => &["dmg", "pkg"],
        "windows" => &["exe", "msi"],
        _ => return Err(UNSUPPORTED),
    };
    let extension = formats
        .iter()
        .find(|extension| path.ends_with(&format!(".{extension}")))
        .ok_or(UNSUPPORTED)?;
    if target_format.is_some_and(|format| format != *extension) {
        return Err(UNSUPPORTED);
    }
    Ok(format!(
        "ordonnanz-{}-{os}-{arch}.{extension}",
        manifest.version
    ))
}

/// Bounds and hashes bytes while writing them into an unnamed temporary file.
pub(crate) struct PackageWriter {
    file: tokio::fs::File,
    digest: Sha256,
    bytes: u64,
}

impl PackageWriter {
    /// Open an empty private temporary file.
    pub(crate) async fn new() -> Result<Self, &'static str> {
        let file = tokio::task::spawn_blocking(tempfile::tempfile)
            .await
            .map_err(|_| "Could not create update staging file.")?
            .map_err(|_| "Could not create update staging file.")?;
        Ok(Self {
            file: tokio::fs::File::from_std(file),
            digest: Sha256::new(),
            bytes: 0,
        })
    }

    /// Append a response chunk without exceeding the package-size limit.
    pub(crate) async fn write(&mut self, data: &[u8]) -> Result<(), &'static str> {
        if data.len() as u64 > MAX_PACKAGE_BYTES - self.bytes {
            return Err("The update package is too large.");
        }
        self.file
            .write_all(data)
            .await
            .map_err(|_| "Could not write the update package.")?;
        self.bytes += data.len() as u64;
        self.digest.update(data);
        Ok(())
    }

    /// Return the staged package only after the digest matches.
    pub(crate) async fn finish(
        mut self,
        manifest: UpdateManifest,
    ) -> Result<StagedUpdate, &'static str> {
        if self.bytes == 0 {
            return Err("The update package is empty.");
        }
        verify_artifact_digest(&manifest, &self.digest.finalize())
            .map_err(|_| "The update package did not match the signed release.")?;
        self.file
            .flush()
            .await
            .map_err(|_| "Could not finish writing the update package.")?;
        self.file
            .rewind()
            .await
            .map_err(|_| "Could not read the staged update package.")?;
        Ok(StagedUpdate {
            offer_id: manifest.signature.to_ascii_lowercase(),
            receipt: StageReceipt {
                version: manifest.version.clone(),
                bytes: self.bytes,
            },
            package: self.file,
            manifest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    fn package_manifest(bytes: &[u8]) -> UpdateManifest {
        UpdateManifest {
            schema_version: crate::updater::UPDATE_SCHEMA,
            version: "0.2.0".to_string(),
            channel: "stable".to_string(),
            target: "linux-x86_64".to_string(),
            notes: String::new(),
            url: "https://updates.example/ordonnanz-package.deb".to_string(),
            sha256: Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            signature: "33".repeat(64),
        }
    }

    #[tokio::test]
    async fn staged_package_retains_exact_verified_bytes() {
        let package = b"first chunk; second chunk";
        let mut writer = PackageWriter::new().await.unwrap();
        writer.write(&package[..12]).await.unwrap();
        writer.write(&package[12..]).await.unwrap();
        let mut update = writer.finish(package_manifest(package)).await.unwrap();
        assert_eq!(update.receipt.bytes, package.len() as u64);
        assert_eq!(update.receipt.version, "0.2.0");
        let mut staged = Vec::new();
        update.package.read_to_end(&mut staged).await.unwrap();
        assert_eq!(staged, package);
    }

    #[tokio::test]
    async fn incomplete_or_oversized_download_does_not_produce_a_receipt() {
        let mut writer = PackageWriter::new().await.unwrap();
        writer.write(b"partial").await.unwrap();
        assert!(
            writer
                .finish(package_manifest(b"complete package"))
                .await
                .is_err()
        );

        let mut writer = PackageWriter::new().await.unwrap();
        writer.bytes = MAX_PACKAGE_BYTES;
        assert!(writer.write(b"overflow").await.is_err());

        let writer = PackageWriter::new().await.unwrap();
        assert!(writer.finish(package_manifest(b"")).await.is_err());
    }

    #[tokio::test]
    async fn save_preserves_exact_bytes_and_existing_downloads() {
        let directory = tempfile::tempdir().unwrap();
        let package = b"synthetic release package";
        let mut writer = PackageWriter::new().await.unwrap();
        writer.write(package).await.unwrap();
        let update = writer.finish(package_manifest(package)).await.unwrap();
        let filename = update
            .save_installer(directory.path(), "linux", "x86_64")
            .await
            .unwrap();
        assert_eq!(filename, "ordonnanz-0.2.0-linux-x86_64.deb");
        let path = directory.path().join(filename);
        assert_eq!(tokio::fs::read(&path).await.unwrap(), package);
        tokio::fs::write(&path, b"existing user file")
            .await
            .unwrap();
        assert!(
            update
                .save_installer(directory.path(), "linux", "x86_64")
                .await
                .is_err()
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"existing user file");
    }

    #[tokio::test]
    async fn format_specific_linux_target_matches_installer_extension() {
        let directory = tempfile::tempdir().unwrap();
        let package = b"synthetic rpm package";
        let mut manifest = package_manifest(package);
        manifest.target = "linux-x86_64-rpm".to_string();
        manifest.url = "https://updates.example/ordonnanz-package.rpm".to_string();
        let mut writer = PackageWriter::new().await.unwrap();
        writer.write(package).await.unwrap();
        let update = writer.finish(manifest.clone()).await.unwrap();
        assert_eq!(
            update
                .save_installer(directory.path(), "linux", "x86_64")
                .await
                .unwrap(),
            "ordonnanz-0.2.0-linux-x86_64.rpm"
        );
        let mut mismatch = manifest;
        mismatch.target = "linux-x86_64-deb".to_string();
        let mut writer = PackageWriter::new().await.unwrap();
        writer.write(package).await.unwrap();
        let update = writer.finish(mismatch).await.unwrap();
        assert!(
            update
                .save_installer(directory.path(), "linux", "x86_64")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn save_refuses_tampered_bytes_and_a_different_platform_format() {
        let directory = tempfile::tempdir().unwrap();
        let mut writer = PackageWriter::new().await.unwrap();
        writer.write(b"original").await.unwrap();
        let mut update = writer.finish(package_manifest(b"original")).await.unwrap();
        assert!(
            update
                .save_installer(directory.path(), "macos", "x86_64")
                .await
                .is_err()
        );
        update.package.write_all(b"tampered").await.unwrap();
        update.package.flush().await.unwrap();
        assert!(
            update
                .save_installer(directory.path(), "linux", "x86_64")
                .await
                .is_err()
        );
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
}
