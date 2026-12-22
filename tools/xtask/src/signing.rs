//! Release artifact signing and verification (`O-06`).
//!
//! Envelopes are Ed25519 signatures over the SHA-256 digest of one artifact, stored beside
//! the artifact as `<artifact>.sig.json` with the public key, digest and hex signature.
//! Verification requires a caller-pinned public key, checks the artifact digest and signature
//! separately, and refuses mismatched names, schemes, keys or tampered bytes.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Signature envelope version.
pub const ENVELOPE_SCHEME: &str = "ed25519-sha256-v1";

/// A detached signature envelope stored beside one artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    /// Scheme name; only `ed25519-sha256-v1` is accepted.
    pub scheme: String,
    /// Artifact file name.
    pub artifact: String,
    /// Hex SHA-256 of the artifact bytes.
    pub sha256: String,
    /// Hex Ed25519 public key that produced the signature.
    pub public_key: String,
    /// Hex Ed25519 signature over the raw 32-byte SHA-256 digest.
    pub signature: String,
}

/// Parse a 64-character hex seed into a signing key.
///
/// # Errors
///
/// Returns an error for wrong length or non-hex input.
pub fn parse_seed_hex(text: &str) -> Result<SigningKey> {
    let bytes = decode_hex(text.trim(), 32).context("signing key must be 32 bytes of hex")?;
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

/// The public key for a signing key as lowercase hex.
pub fn public_key_hex(key: &SigningKey) -> String {
    encode_hex(key.verifying_key().as_bytes())
}

/// Generate a fresh random signing seed as 64 hex characters.
///
/// # Errors
///
/// Returns an error when the operating-system random source fails.
pub fn generate_seed() -> Result<String> {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).map_err(|error| anyhow::anyhow!("random source failed: {error}"))?;
    Ok(encode_hex(&seed))
}

/// Encode release digests and signatures as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Decode a fixed-size hexadecimal release field.
pub(crate) fn decode_hex(text: &str, expected_len: usize) -> Result<Vec<u8>> {
    let text = text.trim();
    if text.len() != expected_len * 2 {
        bail!(
            "expected {} hex characters, got {}",
            expected_len * 2,
            text.len()
        );
    }
    let bytes = text.as_bytes();
    let mut output = Vec::with_capacity(expected_len);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("non-hex character in value"))? as u8;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("non-hex character in value"))? as u8;
        output.push((high << 4) | low);
    }
    Ok(output)
}

/// Sign one artifact and return its envelope (does not write).
///
/// # Errors
///
/// Returns an error when the artifact cannot be read.
pub fn sign_bytes(artifact_name: &str, bytes: &[u8], key: &SigningKey) -> SignatureEnvelope {
    let digest = Sha256::digest(bytes);
    let signature = key.sign(&digest);
    SignatureEnvelope {
        scheme: ENVELOPE_SCHEME.to_string(),
        artifact: artifact_name.to_string(),
        sha256: encode_hex(&digest),
        public_key: public_key_hex(key),
        signature: encode_hex(&signature.to_bytes()),
    }
}

/// Sign an artifact file and return its envelope.
///
/// # Errors
///
/// Returns an error when the file cannot be read.
pub fn sign_artifact(path: &Path, key: &SigningKey) -> Result<SignatureEnvelope> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("artifact path has no file name")?;
    Ok(sign_bytes(name, &bytes, key))
}

/// Default sidecar path (`<artifact>.sig.json`).
pub fn signature_path(artifact: &Path) -> PathBuf {
    let mut name = artifact.as_os_str().to_os_string();
    name.push(".sig.json");
    PathBuf::from(name)
}

/// Write an envelope to `path`.
///
/// # Errors
///
/// Returns an error when the envelope cannot be serialized or written.
pub fn write_envelope(path: &Path, envelope: &SignatureEnvelope) -> Result<()> {
    let mut rendered = serde_json::to_string_pretty(envelope)?;
    rendered.push('\n');
    fs::write(path, rendered).with_context(|| format!("cannot write {}", path.display()))
}

/// Read an envelope from `path`.
///
/// # Errors
///
/// Returns an error when the file cannot be read or is not a valid envelope.
pub fn read_envelope(path: &Path) -> Result<SignatureEnvelope> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&raw).context("invalid signature envelope")
}

/// Verify an artifact against an envelope using a pinned public key.
///
/// # Errors
///
/// Returns an error for a scheme/name/key mismatch, digest mismatch or invalid signature.
pub fn verify_artifact(
    artifact: &Path,
    envelope: &SignatureEnvelope,
    pinned_public_key: &str,
) -> Result<()> {
    if envelope.scheme != ENVELOPE_SCHEME {
        bail!("unsupported signature scheme `{}`", envelope.scheme);
    }
    let name = artifact
        .file_name()
        .and_then(|name| name.to_str())
        .context("artifact path has no file name")?;
    if envelope.artifact != name {
        bail!(
            "signature envelope names `{}` but artifact is `{name}`",
            envelope.artifact
        );
    }
    let pinned = pinned_public_key.trim().to_ascii_lowercase();
    if envelope.public_key.to_ascii_lowercase() != pinned {
        bail!("signature public key does not match the pinned key");
    }
    let key_bytes = decode_hex(&pinned, 32).context("pinned public key is invalid")?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("pinned public key is invalid"))?;
    let verifying = VerifyingKey::from_bytes(&key_array).context("pinned public key is invalid")?;
    let signature_bytes =
        decode_hex(&envelope.signature, 64).context("signature is not 64 bytes of hex")?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature is invalid"))?;
    let signature = Signature::from_bytes(&signature_array);

    let bytes =
        fs::read(artifact).with_context(|| format!("cannot read {}", artifact.display()))?;
    let digest = Sha256::digest(&bytes);
    let digest_text = encode_hex(&digest);
    if digest_text != envelope.sha256.to_ascii_lowercase() {
        bail!("artifact digest does not match the signed digest");
    }
    verifying
        .verify(&digest, &signature)
        .context("Ed25519 signature does not verify")?;
    Ok(())
}

/// Sign a path and write the sidecar, returning the envelope.
///
/// # Errors
///
/// Returns an error when signing or writing fails.
pub fn sign_path(
    artifact: &Path,
    key: &SigningKey,
    output: Option<&Path>,
) -> Result<SignatureEnvelope> {
    let envelope = sign_artifact(artifact, key)?;
    let path = output.map_or_else(|| signature_path(artifact), Path::to_path_buf);
    write_envelope(&path, &envelope)?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ordonnanz-signing-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        dir.join(name)
    }

    #[test]
    fn signing_and_verification_round_trip_and_reject_tampering() {
        let key = parse_seed_hex(&"11".repeat(32)).expect("key");
        let public = public_key_hex(&key);
        let artifact = temp_path("ordonnanz-server.bin");
        fs::write(&artifact, b"release artifact bytes").expect("write");
        let envelope = sign_artifact(&artifact, &key).expect("sign");
        let sidecar = signature_path(&artifact);
        write_envelope(&sidecar, &envelope).expect("write envelope");
        let loaded = read_envelope(&sidecar).expect("read envelope");
        assert_eq!(loaded, envelope);
        verify_artifact(&artifact, &loaded, &public).expect("verifies");

        let other_public = public_key_hex(&parse_seed_hex(&"22".repeat(32)).expect("key"));
        assert!(verify_artifact(&artifact, &loaded, &other_public).is_err());
        assert!(
            verify_artifact(&artifact, &loaded, "not-a-key").is_err(),
            "malformed pinned key is refused"
        );

        fs::write(&artifact, b"tampered bytes").expect("tamper");
        let error = verify_artifact(&artifact, &loaded, &public).expect_err("tamper refused");
        assert!(error.to_string().contains("digest"));
        fs::write(&artifact, b"release artifact bytes").expect("restore");
        let mut wrong_name = loaded.clone();
        wrong_name.artifact = "other.bin".to_string();
        assert!(verify_artifact(&artifact, &wrong_name, &public).is_err());
        let mut bad_sig = loaded.clone();
        bad_sig.signature = "00".repeat(64);
        assert!(verify_artifact(&artifact, &bad_sig, &public).is_err());
        let _ = fs::remove_file(&artifact);
        let _ = fs::remove_file(&sidecar);
    }

    #[test]
    fn generated_seeds_are_valid_and_distinct() {
        let first = generate_seed().expect("seed");
        let second = generate_seed().expect("seed");
        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        let key = parse_seed_hex(&first).expect("key");
        assert_eq!(public_key_hex(&key).len(), 64);
    }
}
