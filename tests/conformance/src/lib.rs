//! CI-only reference oracle harness (`M-09`).
//!
//! The harness is a separate crate with no dependency from the core crates or apps. It
//! validates the pinned reference manifest, locates oracle binaries only through explicit CI
//! environment variables, runs them without a shell and compares their bytes against our
//! output with the first differing offset reported. Release-gate helpers scan artifact trees
//! for reference binary names, so oracle outputs and binaries stay out of shipped artifacts.
//!
//! Invariants: no code path downloads an oracle; an unset environment variable means the
//! oracle is unavailable rather than fetched; byte comparison is exact and deterministic;
//! manifest commits are pinned hex values.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

/// One pinned reference implementation used as an oracle.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OracleSpec {
    /// Human-readable oracle name.
    pub name: String,
    /// Expected binary file name in the oracle environment.
    pub binary: String,
    /// Environment variable that points CI at the binary; never read for production paths.
    pub env_var: String,
    /// Upstream repository URL.
    pub repository: String,
    /// Pinned upstream commit (7 to 40 hex characters).
    pub commit: String,
    /// Protocols or compatibility surfaces this oracle covers.
    pub protocols: Vec<String>,
}

/// The pinned oracle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OracleManifest {
    /// Manifest schema version.
    pub schema: u32,
    /// Human-readable note carried in the checked-in manifest.
    #[serde(default)]
    pub description: String,
    /// Names and markers forbidden in release artifacts.
    #[serde(default)]
    pub release_markers: Vec<String>,
    /// Pinned oracles.
    pub oracles: Vec<OracleSpec>,
}

/// Why a harness operation failed.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    /// The manifest or fixture is malformed or fails validation.
    #[error("invalid conformance data: {0}")]
    Validation(String),
    /// The JSON file could not be read or parsed.
    #[error("conformance file error: {0}")]
    Data(String),
    /// The configured oracle binary does not exist.
    #[error("oracle binary for `{oracle}` does not exist at {path}")]
    BinaryMissing {
        /// Oracle name.
        oracle: String,
        /// Configured path.
        path: String,
    },
    /// The oracle process could not be started.
    #[error("cannot run oracle `{oracle}` at {path}: {source}")]
    Spawn {
        /// Oracle name.
        oracle: String,
        /// Binary path.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The oracle exited nonzero.
    #[error("oracle `{oracle}` failed with status {status}: {stderr}")]
    Exit {
        /// Oracle name.
        oracle: String,
        /// Exit status rendered.
        status: String,
        /// Captured stderr, trimmed and bounded.
        stderr: String,
    },
    /// A filesystem scan failed.
    #[error("cannot scan {path}: {source}")]
    Scan {
        /// Path that failed.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

fn valid_commit(commit: &str) -> bool {
    (7..=40).contains(&commit.len())
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl OracleManifest {
    /// Validate the manifest's structural invariants.
    ///
    /// # Errors
    ///
    /// Returns [`HarnessError::Validation`] for an unsupported schema, empty/duplicate oracle
    /// fields, or a commit that is not pinned hex.
    pub fn validate(&self) -> Result<(), HarnessError> {
        if self.schema != 1 {
            return Err(HarnessError::Validation(format!(
                "unsupported oracle manifest schema {}",
                self.schema
            )));
        }
        if self.oracles.is_empty() {
            return Err(HarnessError::Validation(
                "manifest has no pinned oracles".to_string(),
            ));
        }
        let mut names = BTreeSet::new();
        let mut binaries = BTreeSet::new();
        let mut env_vars = BTreeSet::new();
        for oracle in &self.oracles {
            if oracle.name.trim().is_empty()
                || oracle.binary.trim().is_empty()
                || oracle.env_var.trim().is_empty()
                || oracle.repository.trim().is_empty()
            {
                return Err(HarnessError::Validation(format!(
                    "oracle {:?} has an empty required field",
                    oracle.name
                )));
            }
            if !valid_commit(&oracle.commit) {
                return Err(HarnessError::Validation(format!(
                    "oracle `{}` commit `{}` is not pinned hex",
                    oracle.name, oracle.commit
                )));
            }
            if oracle.protocols.is_empty()
                || oracle
                    .protocols
                    .iter()
                    .any(|protocol| protocol.trim().is_empty())
            {
                return Err(HarnessError::Validation(format!(
                    "oracle `{}` lists no protocols",
                    oracle.name
                )));
            }
            if !names.insert(oracle.name.as_str())
                || !binaries.insert(oracle.binary.as_str())
                || !env_vars.insert(oracle.env_var.as_str())
            {
                return Err(HarnessError::Validation(format!(
                    "oracle `{}` duplicates a name, binary or environment variable",
                    oracle.name
                )));
            }
        }
        if self
            .release_markers
            .iter()
            .any(|marker| marker.trim().is_empty())
        {
            return Err(HarnessError::Validation(
                "release_markers contains an empty marker".to_string(),
            ));
        }
        Ok(())
    }

    /// Run every oracle whose environment variable is configured, returning their names.
    ///
    /// An unset variable is an unavailable oracle, not an error, so hermetic runs stay
    /// offline. A configured variable whose file is missing is an error.
    ///
    /// # Errors
    ///
    /// Returns [`HarnessError::BinaryMissing`] for a configured path that is not a file.
    pub fn configured_oracles(&self) -> Result<Vec<(String, PathBuf)>, HarnessError> {
        let mut configured = Vec::new();
        for oracle in &self.oracles {
            let Some(value) = std::env::var_os(&oracle.env_var) else {
                continue;
            };
            let path = PathBuf::from(value);
            if !path.is_file() {
                return Err(HarnessError::BinaryMissing {
                    oracle: oracle.name.clone(),
                    path: path.display().to_string(),
                });
            }
            configured.push((oracle.name.clone(), path));
        }
        Ok(configured)
    }
}

/// Load and validate an oracle manifest from disk.
///
/// # Errors
///
/// Returns [`HarnessError::Data`] for unreadable/malformed JSON and
/// [`HarnessError::Validation`] for structural violations.
pub fn load_manifest(path: &Path) -> Result<OracleManifest, HarnessError> {
    let raw = fs::read_to_string(path).map_err(|error| HarnessError::Data(error.to_string()))?;
    let manifest: OracleManifest =
        serde_json::from_str(&raw).map_err(|error| HarnessError::Data(error.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

/// Load and validate the committed manifest.
///
/// # Errors
///
/// Returns [`HarnessError`] when the embedded manifest is malformed.
pub fn embedded_manifest() -> Result<OracleManifest, HarnessError> {
    let manifest: OracleManifest = serde_json::from_str(include_str!("../oracles.json"))
        .map_err(|error| HarnessError::Data(error.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

/// First byte difference between expected and actual output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteDiff {
    /// Zero-based first differing offset.
    pub offset: usize,
    /// Expected bytes starting at the offset, bounded to 16 bytes.
    pub expected: Vec<u8>,
    /// Actual bytes starting at the offset, bounded to 16 bytes.
    pub actual: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

impl ByteDiff {
    /// Render the difference for CI logs.
    pub fn render(&self) -> String {
        format!(
            "byte mismatch at offset {}: expected {} actual {}",
            self.offset,
            hex(&self.expected),
            hex(&self.actual)
        )
    }
}

/// Compare oracle bytes with our bytes exactly.
///
/// # Errors
///
/// Returns [`ByteDiff`] at the first differing offset or when lengths differ.
pub fn compare_bytes(expected: &[u8], actual: &[u8]) -> Result<(), ByteDiff> {
    let common = expected.len().min(actual.len());
    let mismatch = (0..common).find(|offset| expected[*offset] != actual[*offset]);
    let offset = match mismatch {
        Some(offset) => offset,
        None if expected.len() == actual.len() => return Ok(()),
        None => common,
    };
    let end_expected = (offset + 16).min(expected.len());
    let end_actual = (offset + 16).min(actual.len());
    Err(ByteDiff {
        offset,
        expected: expected
            .get(offset..end_expected)
            .unwrap_or_default()
            .to_vec(),
        actual: actual.get(offset..end_actual).unwrap_or_default().to_vec(),
    })
}

/// Run an oracle binary without a shell and capture its stdout bytes.
///
/// # Errors
///
/// Returns [`HarnessError::BinaryMissing`] when the path is not a file,
/// [`HarnessError::Spawn`] when execution fails, and [`HarnessError::Exit`] for a nonzero
/// exit status.
pub fn run_binary(name: &str, path: &Path, args: &[String]) -> Result<Vec<u8>, HarnessError> {
    if !path.is_file() {
        return Err(HarnessError::BinaryMissing {
            oracle: name.to_string(),
            path: path.display().to_string(),
        });
    }
    let output = Command::new(path)
        .args(args)
        .output()
        .map_err(|source| HarnessError::Spawn {
            oracle: name.to_string(),
            path: path.display().to_string(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HarnessError::Exit {
            oracle: name.to_string(),
            status: output.status.to_string(),
            stderr: stderr.chars().take(512).collect(),
        });
    }
    Ok(output.stdout)
}

/// Run a located oracle and capture its stdout bytes.
///
/// # Errors
///
/// Propagates [`HarnessError`] from binary execution.
pub fn run_oracle(
    spec: &OracleSpec,
    path: &Path,
    args: &[String],
) -> Result<Vec<u8>, HarnessError> {
    run_binary(&spec.name, path, args)
}

/// One forbidden artifact finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Path relative to the scanned root when possible.
    pub path: String,
    /// Forbidden name or marker that matched.
    pub marker: String,
}

/// Go's build-info magic, present in Go executables including pinned reference oracles.
const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";

/// Scan an artifact tree for reference oracle binaries or version markers.
///
/// File and directory names are checked directly. Text files and Go executables are
/// scanned for marker bytes; compiled Rust binaries are skipped because shipping
/// features legitimately embed names such as `sing-box` and `xray-core`.
///
/// # Errors
///
/// Returns [`HarnessError::Scan`] when a directory or file cannot be read.
pub fn scan_release_tree(
    root: &Path,
    manifest: &OracleManifest,
) -> Result<Vec<Finding>, HarnessError> {
    let mut markers: Vec<String> = manifest
        .release_markers
        .iter()
        .cloned()
        .chain(manifest.oracles.iter().map(|oracle| oracle.binary.clone()))
        .chain(manifest.oracles.iter().map(|oracle| oracle.name.clone()))
        .collect();
    markers.sort();
    markers.dedup();
    let mut findings = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = fs::read_dir(&current).map_err(|source| HarnessError::Scan {
            path: current.display().to_string(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| HarnessError::Scan {
                path: current.display().to_string(),
                source,
            })?;
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            if path.is_dir() {
                for marker in &markers {
                    if relative
                        .to_ascii_lowercase()
                        .contains(&marker.to_ascii_lowercase())
                    {
                        findings.push(Finding {
                            path: relative.clone(),
                            marker: marker.clone(),
                        });
                        break;
                    }
                }
                stack.push(path);
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            for marker in &markers {
                if file_name
                    .to_ascii_lowercase()
                    .contains(&marker.to_ascii_lowercase())
                {
                    findings.push(Finding {
                        path: relative.clone(),
                        marker: marker.clone(),
                    });
                }
            }
            let bytes = fs::read(&path).map_err(|source| HarnessError::Scan {
                path: path.display().to_string(),
                source,
            })?;
            let is_text = !bytes.contains(&0);
            let is_go_binary = bytes
                .windows(GO_BUILDINFO_MAGIC.len())
                .any(|window| window == GO_BUILDINFO_MAGIC);
            if !is_text && !is_go_binary {
                continue;
            }
            for marker in &markers {
                if bytes
                    .windows(marker.len())
                    .any(|window| window.eq_ignore_ascii_case(marker.as_bytes()))
                {
                    findings.push(Finding {
                        path: relative.clone(),
                        marker: marker.clone(),
                    });
                }
            }
        }
    }
    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.marker.cmp(&right.marker))
    });
    findings.dedup();
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct ByteCases {
        cases: Vec<ByteCase>,
    }

    #[derive(Debug, Deserialize)]
    struct ByteCase {
        name: String,
        reference: String,
        actual: String,
        expect_match: bool,
        expected_offset: Option<usize>,
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        bytes
            .chunks(2)
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).expect("hex") as u8;
                let low = (pair[1] as char).to_digit(16).expect("hex") as u8;
                (high << 4) | low
            })
            .collect()
    }

    #[test]
    fn embedded_manifest_is_pinned_and_valid() {
        let manifest = embedded_manifest().expect("manifest");
        assert_eq!(manifest.schema, 1);
        assert!(manifest.oracles.len() >= 4);
        for oracle in &manifest.oracles {
            assert!(oracle.protocols.iter().any(|protocol| !protocol.is_empty()));
        }
        let mut bad = manifest.clone();
        bad.oracles[0].commit = "nothex".to_string();
        assert!(matches!(bad.validate(), Err(HarnessError::Validation(_))));
        let mut duplicate = manifest.clone();
        let first = duplicate.oracles[0].clone();
        duplicate.oracles.push(first);
        assert!(matches!(
            duplicate.validate(),
            Err(HarnessError::Validation(_))
        ));
    }

    #[test]
    fn byte_fixture_reports_exact_differences() {
        let raw = include_str!("../fixtures/byte-cases.json");
        let cases: ByteCases = serde_json::from_str(raw).expect("fixture parses");
        for case in cases.cases {
            let reference = decode_hex(&case.reference);
            let actual = decode_hex(&case.actual);
            let result = compare_bytes(&reference, &actual);
            assert_eq!(result.is_ok(), case.expect_match, "case {}", case.name);
            if let Some(offset) = case.expected_offset {
                let diff = result.expect_err("expected mismatch");
                assert_eq!(diff.offset, offset, "case {}", case.name);
                assert!(diff.render().contains("byte mismatch at offset"));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_oracle_process_is_executed_without_a_shell_and_bytes_compare() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("conformance-oracle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let script = dir.join("fake-oracle");
        fs::write(&script, "#!/bin/sh\nprintf '\\001\\002\\003\\004'\n").expect("script");
        let mut permissions = fs::metadata(&script).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions).expect("chmod");
        let bytes = run_binary("fake", &script, &[]).expect("runs");
        assert_eq!(bytes, vec![1, 2, 3, 4]);
        assert!(compare_bytes(&[1, 2, 3, 4], &bytes).is_ok());
        let diff = compare_bytes(&[1, 2, 9, 4], &bytes).expect_err("differs");
        assert_eq!(diff.offset, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_scan_finds_oracle_names_and_markers_and_passes_clean_trees() {
        let manifest = embedded_manifest().expect("manifest");
        let dir = std::env::temp_dir().join(format!("conformance-release-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("clean")).expect("clean dir");
        fs::write(
            dir.join("clean").join("ordonnanzd"),
            b"\x7fELF\0ordinary binary mentioning sing-box and xray-core",
        )
        .expect("writes");
        let clean = scan_release_tree(&dir.join("clean"), &manifest).expect("scans");
        assert!(clean.is_empty(), "clean tree has no findings: {clean:?}");

        fs::create_dir_all(dir.join("dirty")).expect("dirty dir");
        fs::write(dir.join("dirty").join("xray"), b"reference binary").expect("writes");
        let dirty = scan_release_tree(&dir.join("dirty"), &manifest).expect("scans");
        assert!(
            dirty.iter().any(|finding| finding.path.contains("xray")),
            "oracle binary name is found: {dirty:?}"
        );
        fs::write(
            dir.join("dirty").join("notes.txt"),
            b"built with wireguard-go marker",
        )
        .expect("writes marker");
        let dirty = scan_release_tree(&dir.join("dirty"), &manifest).expect("scans");
        assert!(dirty.iter().any(|finding| finding.marker == "wireguard-go"));
        let mut renamed_go = GO_BUILDINFO_MAGIC.to_vec();
        renamed_go.extend_from_slice(b"\0github.com/SagerNet/sing-box");
        fs::write(dir.join("dirty").join("renamed-oracle"), renamed_go).expect("writes go binary");
        let dirty = scan_release_tree(&dir.join("dirty"), &manifest).expect("scans");
        assert!(
            dirty
                .iter()
                .any(|finding| finding.path == "renamed-oracle" && finding.marker == "sing-box"),
            "renamed Go oracle is found: {dirty:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_oracle_binary_is_checked_into_the_conformance_directory() {
        let manifest = embedded_manifest().expect("manifest");
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut stack = vec![root.to_path_buf()];
        while let Some(current) = stack.pop() {
            for entry in fs::read_dir(&current).expect("read dir") {
                let entry = entry.expect("entry");
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().and_then(|name| name.to_str()) != Some("target") {
                        stack.push(path);
                    }
                } else if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                    for oracle in &manifest.oracles {
                        assert_ne!(name, oracle.binary, "oracle binary checked in");
                    }
                }
            }
        }
    }

    #[test]
    fn unset_oracle_environment_is_unavailable_not_fetched() {
        let manifest = embedded_manifest().expect("manifest");
        // All configured oracle variables are ordinarily unset in hermetic runs; any that
        // are set must point at a real executable file.
        let configured = manifest
            .configured_oracles()
            .expect("no missing configured files");
        for (name, path) in configured {
            assert!(path.is_file(), "{name} points at an existing file");
        }
    }

    #[cfg(feature = "conformance")]
    #[test]
    fn conformance_feature_reports_pinned_oracles_that_are_configured() {
        let manifest = embedded_manifest().expect("manifest");
        let configured = manifest.configured_oracles().expect("oracle env");
        assert_eq!(
            configured.len(),
            manifest
                .oracles
                .iter()
                .filter(|oracle| { std::env::var_os(&oracle.env_var).is_some() })
                .count()
        );
    }
}
