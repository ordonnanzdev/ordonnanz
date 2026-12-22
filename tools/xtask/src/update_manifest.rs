//! Generate a signed manifest for one final desktop package or Android APK.
//!
//! The caller supplies the authorized key and HTTPS destination. This command hashes the
//! package bytes, validates the desktop feed fields and returns JSON without publishing it.

use std::io::Read as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const SCHEMA: u32 = 2;
/// Maximum manifest response accepted by the update reader.
pub(crate) const MAX_MANIFEST_BYTES: usize = 32 * 1024;

/// Metadata to bind to the exact package bytes.
#[derive(Serialize)]
pub(crate) struct Release<'a> {
    pub(crate) version: &'a str,
    pub(crate) channel: &'a str,
    pub(crate) target: &'a str,
    pub(crate) url: &'a str,
    pub(crate) notes: &'a str,
}

#[derive(Serialize)]
struct Manifest<'a> {
    schema_version: u32,
    #[serde(flatten)]
    release: Release<'a>,
    sha256: String,
    signature: String,
}

/// Read UTF-8 release notes within the feed's total size limit.
pub(crate) fn read_notes(path: &Path) -> Result<String> {
    let notes = std::fs::File::open(path).context("cannot open release notes")?;
    let mut text = String::new();
    notes
        .take((MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .context("cannot read UTF-8 release notes")?;
    ensure!(
        text.len() <= MAX_MANIFEST_BYTES,
        "release notes are too large"
    );
    Ok(text)
}

/// Sign metadata and a streaming digest of the final package with the release key.
pub(crate) fn sign(
    mut package: impl std::io::Read,
    release: Release<'_>,
    key: &SigningKey,
) -> Result<Vec<u8>> {
    validate_release(&release)?;
    let sha256 = package_digest(&mut package)?;
    let signature =
        crate::signing::encode_hex(&key.sign(payload(&release, &sha256).as_bytes()).to_bytes());
    let mut json = serde_json::to_vec_pretty(&Manifest {
        schema_version: SCHEMA,
        release,
        sha256,
        signature,
    })?;
    json.push(b'\n');
    ensure!(
        json.len() <= MAX_MANIFEST_BYTES,
        "the update manifest is too large"
    );
    Ok(json)
}

fn validate_release(release: &Release<'_>) -> Result<()> {
    ensure!(
        matches!(release.channel, "stable" | "beta"),
        "unknown update channel"
    );
    let version = semver::Version::parse(release.version).context("invalid release version")?;
    ensure!(
        release.channel != "stable" || version.pre.is_empty(),
        "stable requires a final release version"
    );
    validate_target(release.target)?;
    let url = validate_url(release.url)?;
    if release.target.starts_with("android-") {
        ensure!(
            url.path().ends_with(".apk"),
            "Android updates require an APK URL"
        );
    }
    if let Some(format) = release.target.splitn(3, '-').nth(2) {
        let expected = match format {
            "deb" => ".deb",
            "rpm" => ".rpm",
            "apk" => ".apk",
            "appimage" => ".appimage",
            "arch" => ".pkg.tar.zst",
            _ => anyhow::bail!("unknown Linux package target"),
        };
        ensure!(
            url.path().to_ascii_lowercase().ends_with(expected),
            "Linux package target must match the package extension"
        );
    }
    Ok(())
}

/// Check the release target before looking up its assets.
pub(crate) fn validate_target(target: &str) -> Result<()> {
    let parts: Vec<&str> = target.split('-').collect();
    ensure!(
        (2..=3).contains(&parts.len()),
        "use an OS-architecture target"
    );
    let (os, arch) = (parts[0], parts[1]);
    ensure!(
        matches!(os, "linux" | "macos" | "windows" | "android")
            && matches!(arch, "x86_64" | "aarch64" | "universal"),
        "unknown update target"
    );
    ensure!(
        arch != "universal" || os == "android",
        "unknown update target"
    );
    if parts.len() == 3 {
        ensure!(
            os == "linux" && matches!(parts[2], "deb" | "rpm" | "apk" | "appimage" | "arch"),
            "unknown Linux package target"
        );
    }
    Ok(())
}

/// Compute the package digest while keeping memory use independent of package size.
pub(crate) fn package_digest(mut package: impl std::io::Read) -> Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let length = package
            .read(&mut buffer)
            .context("cannot read update package")?;
        if length == 0 {
            break;
        }
        total += length as u64;
        digest.update(&buffer[..length]);
    }
    ensure!(total > 0, "the update package is empty");
    Ok(crate::signing::encode_hex(&digest.finalize()))
}

fn payload(release: &Release<'_>, sha256: &str) -> String {
    format!(
        "schema={SCHEMA}\nversion={}\nchannel={}\ntarget={}\nurl={}\nsha256={sha256}\nnotes={}",
        release.version, release.channel, release.target, release.url, release.notes
    )
}

/// Verify that a configured endpoint is a credential-free HTTPS URL.
pub(crate) fn validate_url(text: &str) -> Result<url::Url> {
    const ERROR: &str = "the package URL must be HTTPS without credentials, a query or a fragment";
    let authority = text
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .context(ERROR)?;
    ensure!(
        text.len() <= 512
            && !authority.is_empty()
            && !authority.contains('@')
            && !text.contains('\\')
            && !text.chars().any(|c| c.is_control() || c.is_whitespace()),
        ERROR
    );
    let url = url::Url::parse(text).map_err(|_| anyhow::anyhow!(ERROR))?;
    ensure!(
        url.host().is_some() && url.query().is_none() && url.fragment().is_none(),
        ERROR
    );
    Ok(url)
}

/// Signed fields used to prepare a feed snapshot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedManifest {
    schema_version: u32,
    pub(crate) version: String,
    pub(crate) channel: String,
    pub(crate) target: String,
    pub(crate) url: String,
    pub(crate) sha256: String,
    #[serde(default)]
    notes: String,
    signature: String,
}

/// Verify the manifest with the independently configured release key.
pub(crate) fn verify_manifest(bytes: &[u8], key: &str) -> Result<SignedManifest> {
    ensure!(
        bytes.len() <= MAX_MANIFEST_BYTES,
        "the update manifest is too large"
    );
    let manifest: SignedManifest =
        serde_json::from_slice(bytes).context("invalid update manifest")?;
    ensure!(
        manifest.schema_version == SCHEMA,
        "unsupported update manifest schema"
    );
    let release = Release {
        version: &manifest.version,
        channel: &manifest.channel,
        target: &manifest.target,
        url: &manifest.url,
        notes: &manifest.notes,
    };
    validate_release(&release)?;
    crate::signing::decode_hex(&manifest.sha256, 32).context("invalid package digest")?;
    let public: [u8; 32] = crate::signing::decode_hex(key, 32)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid release public key"))?;
    let signature: [u8; 64] = crate::signing::decode_hex(&manifest.signature, 64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid update signature"))?;
    let key = VerifyingKey::from_bytes(&public).context("invalid release public key")?;
    key.verify_strict(
        payload(&release, &manifest.sha256).as_bytes(),
        &Signature::from_bytes(&signature),
    )
    .context("update manifest signature did not verify")?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_matches_the_desktop_signing_contract() {
        for target in ["linux-x86_64", "linux-x86_64-deb", "linux-x86_64-rpm"] {
            validate_target(target).unwrap();
        }
        for target in [
            "linux-x86_64-dmg",
            "macos-x86_64-deb",
            "android-universal-deb",
            "linux-universal",
        ] {
            assert!(validate_target(target).is_err(), "{target}");
        }
        let key = SigningKey::from_bytes(&[0x33; 32]);
        let manifest = sign(
            b"abc".as_slice(),
            Release {
                version: "0.2.0",
                channel: "stable",
                target: "linux-x86_64",
                url: "https://updates.example/package",
                notes: "Line 1\nLine 2",
            },
            &key,
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["version"], "0.2.0");
        assert_eq!(json["channel"], "stable");
        assert_eq!(json["target"], "linux-x86_64");
        assert_eq!(json["url"], "https://updates.example/package");
        assert_eq!(json["notes"], "Line 1\nLine 2");
        assert_eq!(json["sha256"], digest);

        let payload = format!(
            "schema=2\nversion=0.2.0\nchannel=stable\ntarget=linux-x86_64\nurl=https://updates.example/package\nsha256={digest}\nnotes=Line 1\nLine 2"
        );
        assert_eq!(
            json["signature"],
            crate::signing::encode_hex(&key.sign(payload.as_bytes()).to_bytes())
        );
    }

    #[test]
    fn invalid_inputs_cannot_produce_a_manifest() {
        assert!(validate_url("https://user@updates.example/package").is_err());
        assert!(validate_url("https://updates.example/package?access=example").is_err());
        assert!(validate_url("http://updates.example/package").is_err());
        let key = SigningKey::from_bytes(&[0x33; 32]);
        for (version, target, bytes) in [
            ("0.2.0-rc.1", "linux-x86_64", b"package".as_slice()),
            ("0.2.0", "linux/../private", b"package".as_slice()),
            ("0.2.0", "linux-x86_64", b"".as_slice()),
        ] {
            assert!(
                sign(
                    bytes,
                    Release {
                        version,
                        channel: "stable",
                        target,
                        url: "https://updates.example/package",
                        notes: "",
                    },
                    &key
                )
                .is_err()
            );
        }
    }
}
