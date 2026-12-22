//! O-07 reproducible release build verification.
//!
//! The command builds the five release binaries twice into isolated `CARGO_TARGET_DIR`
//! directories with a canonical environment (`SOURCE_DATE_EPOCH`, no incremental state,
//! no compiler wrappers, release profile pinned) and path remapping
//! (`--remap-path-prefix` for the workspace, Cargo home, Rust sysroot and target dir), then
//! hashes every artifact with SHA-256 and compares the two manifests byte-for-byte by hash.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Default `SOURCE_DATE_EPOCH` when the caller does not provide one.
pub const DEFAULT_SOURCE_DATE_EPOCH: &str = "0";

/// Release binaries compared by the reproducible build check.
pub const RELEASE_TARGETS: [(&str, &str); 5] = [
    ("ordonnanz-cli", "ordonnanz"),
    ("ordonnanz-daemon", "ordonnanzd"),
    ("ordonnanz-helper", "ordonnanz-helper"),
    ("ordonnanz-mcp", "ordonnanz-mcp"),
    ("ordonnanz-server", "ordonnanz-server"),
];

/// SHA-256 description of one release binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactHash {
    /// Binary file name.
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Recorded result of the two-build reproducibility verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityReport {
    /// Report schema version.
    pub schema: u32,
    /// Rust compiler version string.
    pub rustc: String,
    /// Target triple, or host default when omitted.
    pub target: Option<String>,
    /// Pinned `SOURCE_DATE_EPOCH` value.
    pub source_date_epoch: String,
    /// Number of independent isolated builds compared.
    pub isolated_builds: u32,
    /// Whether every artifact hash matched.
    pub identical: bool,
    /// Sorted artifact hashes.
    pub artifacts: Vec<ArtifactHash>,
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn sort_remaps(remaps: &mut [(PathBuf, &'static str)]) {
    remaps.sort_by(|left, right| {
        right
            .0
            .as_os_str()
            .len()
            .cmp(&left.0.as_os_str().len())
            .then_with(|| left.0.cmp(&right.0))
    });
}

fn compose_rustflags(
    existing_encoded: Option<&str>,
    existing_rustflags: Option<&str>,
    remaps: &[(PathBuf, &'static str)],
) -> String {
    let mut tokens: Vec<String> = if let Some(encoded) = existing_encoded {
        encoded
            .split('\u{1f}')
            .filter(|token| !token.is_empty())
            .map(str::to_string)
            .collect()
    } else if let Some(flags) = existing_rustflags {
        flags.split_whitespace().map(str::to_string).collect()
    } else {
        Vec::new()
    };
    let mut ordered = remaps.to_vec();
    sort_remaps(&mut ordered);
    for (source, destination) in ordered {
        tokens.push(format!(
            "--remap-path-prefix={}={destination}",
            source.display()
        ));
    }
    tokens.join("\u{1f}")
}

fn sysroot(program: &OsString) -> Option<PathBuf> {
    let output = Command::new(program)
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(PathBuf::from(text))
    }
}

fn build_plan(
    root: &Path,
    target_dir: &Path,
    existing_encoded: Option<&str>,
    existing_rustflags: Option<&str>,
) -> (PathBuf, PathBuf, String) {
    let root = canonical(root);
    let target_dir = canonical(target_dir);
    let mut remaps: Vec<(PathBuf, &'static str)> = vec![
        (target_dir.clone(), "/target"),
        (root.clone(), "/workspace/ordonnanz"),
    ];
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
        let path = PathBuf::from(cargo_home);
        if path.is_absolute() {
            remaps.push((canonical(&path), "/cargo"));
        }
    } else if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        remaps.push((canonical(&PathBuf::from(home).join(".cargo")), "/cargo"));
    }
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME") {
        let path = PathBuf::from(rustup_home);
        if path.is_absolute() {
            remaps.push((canonical(&path), "/rustup"));
        }
    } else if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        remaps.push((canonical(&PathBuf::from(home).join(".rustup")), "/rustup"));
    }
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    if let Some(sysroot) = sysroot(&rustc) {
        remaps.push((canonical(&sysroot), "/rust"));
    }
    let encoded = compose_rustflags(existing_encoded, existing_rustflags, &remaps);
    (root, target_dir, encoded)
}

fn resolve_source_date_epoch(explicit: Option<&str>) -> Result<String> {
    let value = match explicit {
        Some(value) => value.to_string(),
        None => std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_SOURCE_DATE_EPOCH.to_string()),
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("SOURCE_DATE_EPOCH must be Unix epoch seconds (digits only), got `{value}`");
    }
    Ok(value)
}

fn build_once(
    root: &Path,
    target_dir: &Path,
    target_triple: Option<&str>,
    source_date_epoch: &str,
    label: &str,
) -> Result<Vec<ArtifactHash>> {
    let existing_encoded = std::env::var("CARGO_ENCODED_RUSTFLAGS").ok();
    let existing_rustflags = std::env::var("RUSTFLAGS").ok();
    let (root_path, target_dir_path, encoded_flags) = build_plan(
        root,
        target_dir,
        existing_encoded.as_deref(),
        existing_rustflags.as_deref(),
    );
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let mut command = Command::new(cargo);
    command
        .current_dir(&root_path)
        .arg("build")
        .arg("--locked")
        .arg("--release")
        .arg("--bins");
    for (package, _) in RELEASE_TARGETS {
        command.arg("-p").arg(package);
    }
    if let Some(triple) = target_triple {
        command.arg("--target").arg(triple);
    }
    command
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_flags)
        .env("CARGO_TARGET_DIR", &target_dir_path)
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TERM_COLOR", "never")
        .env("SOURCE_DATE_EPOCH", source_date_epoch)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1")
        .env("CARGO_PROFILE_RELEASE_LTO", "false")
        .env("CARGO_PROFILE_RELEASE_DEBUG", "false")
        .env("CARGO_PROFILE_RELEASE_INCREMENTAL", "false");
    println!(
        "==> reproducible build {label}: cargo build --locked --release --bins into {}",
        target_dir_path.display()
    );
    let status = command
        .status()
        .with_context(|| format!("cannot run cargo build for reproducible build {label}"))?;
    if !status.success() {
        bail!("reproducible build {label} failed with {status}");
    }
    let release_dir = match target_triple {
        Some(triple) => target_dir_path.join(triple).join("release"),
        None => target_dir_path.join("release"),
    };
    let windows = target_triple.map_or(cfg!(windows), |triple| triple.contains("windows"));
    collect_artifacts(&release_dir, windows)
}

fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut file =
        fs::File::open(path).with_context(|| format!("cannot open artifact {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut bytes = 0_u64;
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("cannot read artifact {}", path.display()))?;
        if read == 0 {
            break;
        }
        bytes = bytes.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((bytes, hex))
}

/// Hash every release binary in `release_dir`, sorted by file name.
pub fn collect_artifacts(release_dir: &Path, windows: bool) -> Result<Vec<ArtifactHash>> {
    let suffix = if windows { ".exe" } else { "" };
    let mut names: Vec<(&str, String)> = RELEASE_TARGETS
        .iter()
        .map(|(_, binary)| (*binary, format!("{binary}{suffix}")))
        .collect();
    names.sort_by(|left, right| left.1.cmp(&right.1));
    let mut artifacts = Vec::with_capacity(names.len());
    for (_, name) in names {
        let path = release_dir.join(&name);
        if !path.is_file() {
            bail!("missing release artifact {}", path.display());
        }
        let (bytes, sha256) = sha256_file(&path)?;
        artifacts.push(ArtifactHash {
            name,
            bytes,
            sha256,
        });
    }
    Ok(artifacts)
}

/// Compare two sorted artifact manifests and return human-readable differences.
pub fn compare_artifacts(left: &[ArtifactHash], right: &[ArtifactHash]) -> Vec<String> {
    let left_map: BTreeMap<&str, &ArtifactHash> = left
        .iter()
        .map(|artifact| (artifact.name.as_str(), artifact))
        .collect();
    let right_map: BTreeMap<&str, &ArtifactHash> = right
        .iter()
        .map(|artifact| (artifact.name.as_str(), artifact))
        .collect();
    let mut names: Vec<&str> = left_map.keys().chain(right_map.keys()).copied().collect();
    names.sort_unstable();
    names.dedup();
    let mut differences = Vec::new();
    for name in names {
        match (left_map.get(name), right_map.get(name)) {
            (Some(first), Some(second)) if first == second => {}
            (Some(first), Some(second)) => differences.push(format!(
                "{name}: build A {}({}) != build B {}({})",
                first.sha256, first.bytes, second.sha256, second.bytes
            )),
            (Some(first), None) => {
                differences.push(format!("{name}: only in build A ({})", first.sha256))
            }
            (None, Some(second)) => {
                differences.push(format!("{name}: only in build B ({})", second.sha256))
            }
            (None, None) => {}
        }
    }
    differences
}

/// Verify the release profile is pinned in `Cargo.toml`.
pub fn check_release_profile(root: &Path) -> Result<()> {
    let manifest = fs::read_to_string(root.join("Cargo.toml"))
        .context("cannot read workspace Cargo.toml for release profile check")?;
    let Some(profile_start) = manifest.find("[profile.release]") else {
        bail!("Cargo.toml lacks [profile.release] reproducibility settings");
    };
    let profile = &manifest[profile_start..];
    if !profile.contains("codegen-units = 1") || !profile.contains("incremental = false") {
        bail!("[profile.release] must pin codegen-units = 1 and incremental = false");
    }
    Ok(())
}

/// Run the two-build reproducibility check.
pub fn run(arguments: &[String]) -> Result<()> {
    let root = crate::generate::workspace_root();
    let target_triple = crate::flag_value(arguments, "--target")?;
    let epoch_override = crate::flag_value(arguments, "--source-date-epoch")?;
    verify_with(&root, target_triple.as_deref(), epoch_override.as_deref())
}

fn verify_with(
    root: &Path,
    target_triple: Option<&str>,
    epoch_override: Option<&str>,
) -> Result<()> {
    check_release_profile(root)?;
    let source_date_epoch = resolve_source_date_epoch(epoch_override)?;
    let work_root = root.join("target/reproducibility");
    let build_a = work_root.join("a");
    let build_b = work_root.join("b");
    for directory in [&build_a, &build_b] {
        if directory.exists() {
            fs::remove_dir_all(directory).with_context(|| {
                format!("cannot clean old build directory {}", directory.display())
            })?;
        }
    }
    fs::create_dir_all(&work_root)
        .with_context(|| format!("cannot create {}", work_root.display()))?;
    let first = build_once(root, &build_a, target_triple, &source_date_epoch, "A")?;
    let second = build_once(root, &build_b, target_triple, &source_date_epoch, "B")?;
    let differences = compare_artifacts(&first, &second);
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let report = ReproducibilityReport {
        schema: 1,
        rustc: rustc_version,
        target: target_triple.map(str::to_string),
        source_date_epoch: source_date_epoch.clone(),
        isolated_builds: 2,
        identical: differences.is_empty(),
        artifacts: first.clone(),
    };
    let report_path = work_root.join("report.json");
    fs::write(
        &report_path,
        serde_json::to_vec_pretty(&report).context("serialize reproducibility report")?,
    )
    .with_context(|| format!("cannot write {}", report_path.display()))?;
    if !differences.is_empty() {
        for difference in &differences {
            eprintln!("reproducibility difference: {difference}");
        }
        bail!("two isolated release builds produced different artifact hashes");
    }
    println!(
        "reproducible build: identical hashes for {} artifacts (SOURCE_DATE_EPOCH={source_date_epoch})",
        report.artifacts.len()
    );
    for artifact in &report.artifacts {
        println!(
            "  {}  {:>10} bytes  {}",
            artifact.sha256, artifact.bytes, artifact.name
        );
    }
    println!("report: {}", report_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-xtask-repro-{name}-{}",
            std::process::id()
        ));
        if directory.exists() {
            fs::remove_dir_all(&directory).expect("clean temp dir");
        }
        fs::create_dir_all(&directory).expect("create temp dir");
        directory
    }

    #[test]
    fn sha256_file_matches_known_vector() {
        let directory = temp_dir("hash");
        let path = directory.join("abc.bin");
        fs::write(&path, b"abc").expect("write");
        let (bytes, digest) = sha256_file(&path).expect("hash");
        assert_eq!(bytes, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn artifacts_are_sorted_and_mismatches_are_reported() {
        let directory = temp_dir("artifacts");
        let release_a = directory.join("a");
        let release_b = directory.join("b");
        fs::create_dir_all(&release_a).expect("create a");
        fs::create_dir_all(&release_b).expect("create b");
        for (_, binary) in RELEASE_TARGETS {
            let content = format!("synthetic-{binary}");
            fs::write(release_a.join(binary), content.as_bytes()).expect("write a");
            fs::write(release_b.join(binary), content.as_bytes()).expect("write b");
        }
        let first = collect_artifacts(&release_a, false).expect("collect a");
        let second = collect_artifacts(&release_b, false).expect("collect b");
        assert_eq!(first, second);
        let names: Vec<&str> = first
            .iter()
            .map(|artifact| artifact.name.as_str())
            .collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert_eq!(first.len(), RELEASE_TARGETS.len());
        assert!(compare_artifacts(&first, &second).is_empty());

        fs::write(release_b.join("ordonnanzd"), b"different").expect("mutate b");
        let changed = collect_artifacts(&release_b, false).expect("collect changed");
        let differences = compare_artifacts(&first, &changed);
        assert_eq!(differences.len(), 1);
        assert!(differences[0].contains("ordonnanzd"));
        assert!(differences[0].contains("build A"));
        assert!(differences[0].contains("build B"));

        fs::remove_file(release_a.join("ordonnanz")).expect("remove one");
        assert!(collect_artifacts(&release_a, false).is_err());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn rustflags_append_remaps_in_longest_path_order() {
        let remaps = vec![
            (PathBuf::from("/repo"), "/workspace/ordonnanz"),
            (PathBuf::from("/repo/target/a"), "/target"),
        ];
        let encoded = compose_rustflags(Some("-Dwarnings\u{1f}-Cdebuginfo=0"), None, &remaps);
        let tokens: Vec<&str> = encoded.split('\u{1f}').collect();
        assert_eq!(tokens[0], "-Dwarnings");
        assert_eq!(tokens[1], "-Cdebuginfo=0");
        assert_eq!(tokens[2], "--remap-path-prefix=/repo/target/a=/target");
        assert_eq!(tokens[3], "--remap-path-prefix=/repo=/workspace/ordonnanz");
        let from_legacy = compose_rustflags(None, Some("-Dwarnings -Copt-level=3"), &remaps);
        assert_eq!(
            from_legacy,
            "-Dwarnings\u{1f}-Copt-level=3\u{1f}--remap-path-prefix=/repo/target/a=/target\u{1f}--remap-path-prefix=/repo=/workspace/ordonnanz"
        );
    }

    #[test]
    fn source_date_epoch_is_validated() {
        assert_eq!(
            resolve_source_date_epoch(Some("1765843200")).expect("epoch"),
            "1765843200"
        );
        assert!(resolve_source_date_epoch(Some("")).is_err());
        assert!(resolve_source_date_epoch(Some("2026-12-16")).is_err());
        assert!(resolve_source_date_epoch(Some("12 34")).is_err());
        let report = ReproducibilityReport {
            schema: 1,
            rustc: "rustc test".to_string(),
            target: None,
            source_date_epoch: "0".to_string(),
            isolated_builds: 2,
            identical: true,
            artifacts: vec![ArtifactHash {
                name: "ordonnanzd".to_string(),
                bytes: 1,
                sha256: "00".to_string(),
            }],
        };
        let json = serde_json::to_string(&report).expect("serialize");
        let roundtrip: ReproducibilityReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(roundtrip, report);
    }

    #[test]
    fn release_profile_is_checked() {
        let directory = temp_dir("profile");
        fs::write(
            directory.join("Cargo.toml"),
            "[profile.release]\ncodegen-units = 1\nincremental = false\n",
        )
        .expect("write valid profile");
        check_release_profile(&directory).expect("valid profile");
        fs::write(
            directory.join("Cargo.toml"),
            "[profile.release]\ncodegen-units = 16\n",
        )
        .expect("write invalid profile");
        assert!(check_release_profile(&directory).is_err());
        let _ = fs::remove_dir_all(&directory);
    }
}
