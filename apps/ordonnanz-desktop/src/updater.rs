//! Signed update-manifest validation and artifact verification.
//!
//! Invariants: manifest schema/channel/version/URL/digest/signature are validated before any
//! update is considered available; Ed25519 signature verification uses a pinned public key;
//! artifact bytes must match the signed SHA-256; no network or filesystem access happens here.

use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Update manifest schema version.
pub const UPDATE_SCHEMA: u32 = 2;

/// Signed update channel payload published by the release pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifest {
    /// Schema version; must equal [UPDATE_SCHEMA].
    pub schema_version: u32,
    /// Semantic release version.
    pub version: String,
    /// Update channel: stable or beta.
    pub channel: String,
    /// Target identifier formatted as OS-architecture, optionally with a Linux package format.
    pub target: String,
    /// User-facing release notes.
    #[serde(default)]
    pub notes: String,
    /// HTTPS download URL for the signed artifact.
    pub url: String,
    /// Lowercase/uppercase hex SHA-256 of the artifact bytes.
    pub sha256: String,
    /// Hex Ed25519 signature over [`signing_payload`] with the pinned release key.
    pub signature: String,
}

/// Result of validating an update manifest against the running version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateDecision {
    /// Valid signed manifest advertises a newer version.
    Available,
    /// Valid signed manifest is not newer than the running version.
    UpToDate,
}

/// Why an update manifest or artifact was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("unsupported update schema version {0}")]
    UnsupportedSchema(u32),
    #[error("invalid update channel")]
    InvalidChannel,
    #[error("update is for a different platform")]
    InvalidTarget,
    #[error("invalid semantic version")]
    InvalidVersion,
    #[error("update URL must use HTTPS without credentials, a query or a fragment")]
    InvalidUrl,
    #[error("invalid sha256 digest")]
    InvalidDigest,
    #[error("invalid Ed25519 signature or key")]
    InvalidSignature,
    #[allow(dead_code)]
    #[error("artifact digest does not match the signed manifest")]
    DigestMismatch,
}

fn hex_decode(text: &str, expected_len: usize) -> Option<Vec<u8>> {
    if text.len() != expected_len * 2 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut output = Vec::with_capacity(expected_len);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16)? as u8;
        let low = (pair[1] as char).to_digit(16)? as u8;
        output.push((high << 4) | low);
    }
    Some(output)
}

/// Canonical bytes signed by the release key.
pub fn signing_payload(manifest: &UpdateManifest) -> String {
    format!(
        "schema={}\nversion={}\nchannel={}\ntarget={}\nurl={}\nsha256={}\nnotes={}",
        manifest.schema_version,
        manifest.version,
        manifest.channel,
        manifest.target,
        manifest.url,
        manifest.sha256,
        manifest.notes
    )
}

/// Validate a manifest and decide whether it offers an update.
///
/// # Errors
///
/// Returns [`UpdateError`] for invalid schema/channel/version/url/digest or a signature that
/// does not verify with the pinned public key.
pub fn validate_update_manifest(
    manifest: &UpdateManifest,
    current_version: &str,
    channel: &str,
    target: &str,
    pinned_public_key_hex: &str,
) -> Result<UpdateDecision, UpdateError> {
    if manifest.schema_version != UPDATE_SCHEMA {
        return Err(UpdateError::UnsupportedSchema(manifest.schema_version));
    }
    if !matches!(channel, "stable" | "beta") || manifest.channel != channel {
        return Err(UpdateError::InvalidChannel);
    }
    if manifest.target != target {
        return Err(UpdateError::InvalidTarget);
    }
    let offered = Version::parse(&manifest.version).map_err(|_| UpdateError::InvalidVersion)?;
    let current = Version::parse(current_version).map_err(|_| UpdateError::InvalidVersion)?;
    if channel == "stable" && !offered.pre.is_empty() {
        return Err(UpdateError::InvalidVersion);
    }
    if manifest.url.len() > 512
        || !https_url(&manifest.url).is_some_and(|url| url.query().is_none())
    {
        return Err(UpdateError::InvalidUrl);
    }
    hex_decode(&manifest.sha256, 32).ok_or(UpdateError::InvalidDigest)?;
    let signature_bytes =
        hex_decode(&manifest.signature, 64).ok_or(UpdateError::InvalidSignature)?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| UpdateError::InvalidSignature)?;
    let public_bytes =
        hex_decode(pinned_public_key_hex, 32).ok_or(UpdateError::InvalidSignature)?;
    let public_array: [u8; 32] = public_bytes
        .try_into()
        .map_err(|_| UpdateError::InvalidSignature)?;
    let verifying_key =
        VerifyingKey::from_bytes(&public_array).map_err(|_| UpdateError::InvalidSignature)?;
    let signature = Signature::from_bytes(&signature_array);
    verifying_key
        .verify_strict(signing_payload(manifest).as_bytes(), &signature)
        .map_err(|_| UpdateError::InvalidSignature)?;
    Ok(if offered.cmp_precedence(&current).is_gt() {
        UpdateDecision::Available
    } else {
        UpdateDecision::UpToDate
    })
}

/// Parse an absolute HTTPS URL with no credentials, fragment or invisible characters.
pub fn https_url(text: &str) -> Option<reqwest::Url> {
    if text
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
        || text.contains('\\')
    {
        return None;
    }
    let authority = text
        .strip_prefix("https://")?
        .split(['/', '?', '#'])
        .next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    (url.host().is_some() && url.fragment().is_none()).then_some(url)
}

/// Verify downloaded artifact bytes against a signed manifest and pinned key.
///
/// # Errors
///
/// Returns [`UpdateError`] when the manifest is invalid or the bytes do not match the signed
/// SHA-256 digest.
#[allow(dead_code)]
pub fn verify_update_bytes(
    manifest: &UpdateManifest,
    current_version: &str,
    channel: &str,
    target: &str,
    pinned_public_key_hex: &str,
    bytes: &[u8],
) -> Result<UpdateDecision, UpdateError> {
    let decision = validate_update_manifest(
        manifest,
        current_version,
        channel,
        target,
        pinned_public_key_hex,
    )?;
    let digest = Sha256::digest(bytes);
    verify_artifact_digest(manifest, &digest)?;
    Ok(decision)
}

/// Compare a computed package digest with a previously validated manifest.
pub fn verify_artifact_digest(manifest: &UpdateManifest, digest: &[u8]) -> Result<(), UpdateError> {
    let expected = hex_decode(&manifest.sha256, 32).ok_or(UpdateError::InvalidDigest)?;
    if digest != expected {
        return Err(UpdateError::DigestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    const KEY_SEED: [u8; 32] = [0x33; 32];
    const TARGET: &str = "macos-aarch64";

    fn signed_manifest(version: &str) -> (UpdateManifest, String) {
        let key = SigningKey::from_bytes(&KEY_SEED);
        let public = key
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let artifact = b"signed installer bytes";
        let digest = Sha256::digest(artifact);
        let sha256: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut manifest = UpdateManifest {
            schema_version: UPDATE_SCHEMA,
            version: version.to_string(),
            channel: "stable".to_string(),
            target: TARGET.to_string(),
            notes: "Bug fixes".to_string(),
            url: "https://releases.example/ordonnanz-0.2.0.dmg".to_string(),
            sha256: sha256.clone(),
            signature: String::new(),
        };
        let signature = key.sign(signing_payload(&manifest).as_bytes());
        manifest.signature = signature
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        (manifest, public)
    }

    #[test]
    fn signed_newer_manifest_is_available_and_verifies_artifact_bytes() {
        let (manifest, public) = signed_manifest("0.2.0");
        assert_eq!(
            validate_update_manifest(&manifest, "0.1.0", "stable", TARGET, &public).expect("valid"),
            UpdateDecision::Available
        );
        assert_eq!(
            verify_update_bytes(
                &manifest,
                "0.1.0",
                "stable",
                TARGET,
                &public,
                b"signed installer bytes"
            )
            .expect("artifact"),
            UpdateDecision::Available
        );
        assert_eq!(
            validate_update_manifest(&manifest, "0.2.0", "stable", TARGET, &public)
                .expect("current"),
            UpdateDecision::UpToDate
        );
        assert_eq!(
            validate_update_manifest(&manifest, "0.3.0", "stable", TARGET, &public).expect("newer"),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn tampering_wrong_key_and_invalid_fields_are_refused() {
        let (manifest, public) = signed_manifest("0.2.0");
        let mut tampered = manifest.clone();
        tampered.url = "https://evil.example/ordonnanz.dmg".to_string();
        assert_eq!(
            validate_update_manifest(&tampered, "0.1.0", "stable", TARGET, &public),
            Err(UpdateError::InvalidSignature)
        );
        let mut http = manifest.clone();
        http.url = "http://releases.example/app.dmg".to_string();
        http.signature = String::new();
        assert_eq!(
            validate_update_manifest(&http, "0.1.0", "stable", TARGET, &public),
            Err(UpdateError::InvalidUrl)
        );
        let mut query = manifest.clone();
        query.url.push_str("?access=example");
        assert_eq!(
            validate_update_manifest(&query, "0.1.0", "stable", TARGET, &public),
            Err(UpdateError::InvalidUrl)
        );
        let mut channel = manifest.clone();
        channel.channel = "nightly".to_string();
        assert_eq!(
            validate_update_manifest(&channel, "0.1.0", "stable", TARGET, &public),
            Err(UpdateError::InvalidChannel)
        );
        assert!(
            validate_update_manifest(&manifest, "not-semver", "stable", TARGET, &public).is_err()
        );
        assert_eq!(
            validate_update_manifest(&manifest, "0.1.0", "stable", TARGET, &"00".repeat(32)),
            Err(UpdateError::InvalidSignature)
        );
        assert_eq!(
            verify_update_bytes(&manifest, "0.1.0", "stable", TARGET, &public, b"tampered"),
            Err(UpdateError::DigestMismatch)
        );
    }

    #[test]
    fn signed_release_is_bound_to_channel_target_and_notes() {
        let (mut manifest, public) = signed_manifest("0.2.0");
        assert_eq!(
            validate_update_manifest(&manifest, "0.1.0", "beta", TARGET, &public),
            Err(UpdateError::InvalidChannel)
        );
        assert_eq!(
            validate_update_manifest(&manifest, "0.1.0", "stable", "linux-x86_64", &public),
            Err(UpdateError::InvalidTarget)
        );
        manifest.notes.push_str("\nAltered release notes");
        assert_eq!(
            validate_update_manifest(&manifest, "0.1.0", "stable", TARGET, &public),
            Err(UpdateError::InvalidSignature)
        );
    }

    #[test]
    fn stable_checks_reject_prereleases_and_ignore_build_metadata() {
        let (prerelease, public) = signed_manifest("0.2.0-beta.1");
        assert_eq!(
            validate_update_manifest(&prerelease, "0.1.0", "stable", TARGET, &public),
            Err(UpdateError::InvalidVersion)
        );
        let (same, public) = signed_manifest("0.1.0+build.2");
        assert_eq!(
            validate_update_manifest(&same, "0.1.0+build.1", "stable", TARGET, &public),
            Ok(UpdateDecision::UpToDate)
        );
    }
}
