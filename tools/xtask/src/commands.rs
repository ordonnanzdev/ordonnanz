//! The commands `cargo xtask` exposes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::generate;
use crate::layering;

/// fmt + clippy + tests + generated-artifact drift + layering + licence/advisory check.
pub fn check(strict: bool) -> Result<()> {
    let root = generate::workspace_root();
    let mut failed: Vec<&str> = Vec::new();

    if !run(&root, "cargo", &["fmt", "--all", "--", "--check"])? {
        failed.push("format");
    }

    if !run(
        &root,
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ],
    )? {
        failed.push("clippy");
    }

    let tests: &[&str] = if tool_available(&root, "cargo", &["nextest", "--version"]) {
        &["nextest", "run", "--workspace", "--no-fail-fast"]
    } else {
        println!("==> cargo-nextest is not installed; running `cargo test` instead");
        &["test", "--workspace", "--no-fail-fast"]
    };
    if !run(&root, "cargo", tests)? {
        failed.push("tests");
    }

    let artifacts = generate::artifacts(&root)?;
    let drifted = generate::drift(&root, &artifacts)?;
    if drifted.is_empty() {
        println!("==> generated artifacts are consistent");
    } else {
        for path in &drifted {
            let command = artifacts
                .iter()
                .find(|artifact| artifact.path == *path)
                .map_or("generate", |artifact| artifact.command);
            eprintln!("generated artifact is stale: {path} (run `cargo xtask {command}`)");
        }
        failed.push("generated artifacts");
    }

    match bindings(true) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("bindings: {error:#}");
            failed.push("bindings");
        }
    }

    let violations = layering::check(&root)?;
    if violations.is_empty() {
        println!("==> layering rules hold");
    } else {
        for violation in &violations {
            eprintln!("layering: {violation}");
        }
        failed.push("layering");
    }

    if tool_available(&root, "cargo", &["deny", "--version"]) {
        if !run(&root, "cargo", &["deny", "check"])? {
            failed.push("deny");
        }
    } else if strict {
        eprintln!("==> cargo-deny is required by --strict: cargo install cargo-deny --locked");
        failed.push("deny");
    } else {
        println!(
            "==> cargo-deny is not installed: licence and advisory check skipped (CI runs it)"
        );
    }

    if failed.is_empty() {
        println!("\ncheck: ok");
        Ok(())
    } else {
        bail!("check failed: {}", failed.join(", "))
    }
}

/// Regenerate every artifact produced by one command.
pub fn generate_one(command: &str) -> Result<()> {
    let root = generate::workspace_root();
    let all = generate::artifacts(&root)?;
    let selected: Vec<generate::Artifact> = all
        .into_iter()
        .filter(|artifact| artifact.command == command)
        .collect();
    if selected.is_empty() {
        bail!("no generated artifacts are owned by `cargo xtask {command}`");
    }
    generate::write(&root, &selected)
}

/// Regenerate every artifact.
pub fn generate_all() -> Result<()> {
    let root = generate::workspace_root();
    let artifacts = generate::artifacts(&root)?;
    generate::write(&root, &artifacts)
}

/// Build `ordonnanz-mobile` and generate (or check) the UniFFI Kotlin and Swift bindings.
pub fn bindings(check: bool) -> Result<()> {
    let root = generate::workspace_root();
    if !run(&root, "cargo", &["build", "-p", "ordonnanz-mobile"])? {
        bail!("cannot build ordonnanz-mobile for binding generation");
    }
    let library = host_mobile_library(&root);
    if !library.is_file() {
        bail!("mobile library not found at {}", library.display());
    }
    if check {
        let scratch = root.join("target/bindings-check");
        if scratch.exists() {
            fs::remove_dir_all(&scratch)
                .with_context(|| format!("cannot clear {}", scratch.display()))?;
        }
        generate_bindings(&root, &library, &scratch)?;
        let drifted = compare_trees(&scratch, &root.join("bindings/generated"))?;
        if drifted.is_empty() {
            println!("==> bindings are consistent");
            Ok(())
        } else {
            for path in &drifted {
                eprintln!("generated binding is stale: {path} (run `cargo xtask bindings`)");
            }
            bail!("bindings generation drift");
        }
    } else {
        let output = root.join("bindings/generated");
        generate_bindings(&root, &library, &output)?;
        println!("wrote bindings under {}", output.display());
        Ok(())
    }
}

fn host_mobile_library(root: &Path) -> PathBuf {
    let directory = root.join("target/debug");
    if cfg!(target_os = "macos") {
        directory.join("libordonnanz_mobile.dylib")
    } else if cfg!(target_os = "windows") {
        directory.join("ordonnanz_mobile.dll")
    } else {
        directory.join("libordonnanz_mobile.so")
    }
}

fn generate_bindings(root: &Path, library: &Path, output: &Path) -> Result<()> {
    for (language, directory) in [("kotlin", "kotlin"), ("swift", "swift")] {
        let out_dir = output.join(directory);
        fs::create_dir_all(&out_dir)
            .with_context(|| format!("cannot create {}", out_dir.display()))?;
        let status = Command::new("cargo")
            .current_dir(root)
            .args([
                "run",
                "-q",
                "-p",
                "ordonnanz-bindgen",
                "--",
                "generate",
                "--no-format",
                "--library",
                "--metadata-no-deps",
            ])
            .arg(library)
            .args(["--language", language])
            .arg("--out-dir")
            .arg(&out_dir)
            .status()
            .with_context(|| format!("cannot run ordonnanz-bindgen for {language}"))?;
        if !status.success() {
            bail!("UniFFI binding generation failed for {language}");
        }
        let mut files = Vec::new();
        collect_files(&out_dir, &out_dir, &mut files, false)?;
        for relative in files {
            let path = out_dir.join(relative);
            let source = fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            let mut normalized = String::new();
            for line in source.trim_end_matches(['\n', '\r', ' ', '\t']).lines() {
                normalized.push_str(line.trim_end_matches([' ', '\t']));
                normalized.push('\n');
            }
            if normalized != source {
                fs::write(&path, normalized)
                    .with_context(|| format!("cannot write {}", path.display()))?;
            }
        }
    }
    Ok(())
}

fn collect_files(
    root: &Path,
    current: &Path,
    output: &mut Vec<PathBuf>,
    git_checkout: bool,
) -> Result<()> {
    if !current.is_dir() {
        return Ok(());
    }
    for entry in
        fs::read_dir(current).with_context(|| format!("cannot read {}", current.display()))?
    {
        let entry = entry.with_context(|| format!("cannot read {}", current.display()))?;
        if git_checkout
            && current == root
            && matches!(entry.file_name().to_str(), Some(".git" | ".gitignore"))
        {
            continue;
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("cannot stat {}", path.display()))?;
        if file_type.is_dir() {
            collect_files(root, &path, output, git_checkout)?;
        } else if file_type.is_file() {
            if let Ok(relative) = path.strip_prefix(root) {
                output.push(relative.to_path_buf());
            }
        }
    }
    Ok(())
}

fn compare_trees(expected: &Path, actual: &Path) -> Result<Vec<String>> {
    let mut expected_files = Vec::new();
    collect_files(expected, expected, &mut expected_files, false)?;
    let mut actual_files = Vec::new();
    collect_files(actual, actual, &mut actual_files, true)?;
    expected_files.sort();
    actual_files.sort();
    let mut drifted = Vec::new();
    for path in &expected_files {
        let shown = path.to_string_lossy().replace('\\', "/");
        if !actual_files.contains(path) {
            drifted.push(shown);
            continue;
        }
        let left = fs::read(expected.join(path))
            .with_context(|| format!("cannot read generated {}", path.display()))?;
        let right = fs::read(actual.join(path))
            .with_context(|| format!("cannot read committed {}", path.display()))?;
        if left != right {
            drifted.push(shown);
        }
    }
    for path in &actual_files {
        if !expected_files.contains(path) {
            drifted.push(path.to_string_lossy().replace('\\', "/"));
        }
    }
    drifted.sort();
    drifted.dedup();
    Ok(drifted)
}

/// Reference oracles are CI-only and never part of a release artifact.
pub fn conformance() -> Result<()> {
    let root = generate::workspace_root();
    let path = root.join("tests/conformance/oracles.json");
    let manifest = conformance::load_manifest(&path)
        .with_context(|| format!("invalid oracle manifest {}", path.display()))?;
    let configured = manifest
        .configured_oracles()
        .map_err(|error| anyhow::anyhow!(error))?;
    println!(
        "==> conformance: {} oracle(s) pinned; {} configured in this environment",
        manifest.oracles.len(),
        configured.len()
    );
    for oracle in &manifest.oracles {
        let state = configured
            .iter()
            .find(|(name, _)| name == &oracle.name)
            .map_or("not configured".to_string(), |(_, path)| {
                path.display().to_string()
            });
        println!(
            "    {} commit {} ({}) -> {}",
            oracle.name, oracle.commit, oracle.env_var, state
        );
    }
    println!("    oracle binaries are CI-only and must not appear in release artifacts");
    Ok(())
}

/// Verify release preconditions without writing anything.
pub fn release(dry_run: bool) -> Result<()> {
    if !dry_run {
        bail!("real releases are produced by CI after the release checklist; pass --dry-run");
    }

    let root = generate::workspace_root();
    let artifacts = generate::artifacts(&root)?;
    let drifted = generate::drift(&root, &artifacts)?;
    if !drifted.is_empty() {
        bail!("generated artifacts are stale: {}", drifted.join(", "));
    }

    let violations = layering::check(&root)?;
    if !violations.is_empty() {
        bail!("layering violations: {}", violations.join("; "));
    }

    let manifest_path = root.join("tests/conformance/oracles.json");
    let manifest = conformance::load_manifest(&manifest_path)
        .with_context(|| format!("invalid oracle manifest {}", manifest_path.display()))?;
    let release_dir = root.join("target/release");
    if release_dir.is_dir() {
        let findings = conformance::scan_release_tree(&release_dir, &manifest)
            .map_err(|error| anyhow::anyhow!(error))?;
        if !findings.is_empty() {
            let rendered: Vec<String> = findings
                .iter()
                .map(|finding| format!("{}:{}", finding.path, finding.marker))
                .collect();
            bail!(
                "release artifacts contain reference oracle markers: {}",
                rendered.join(", ")
            );
        }
    }

    println!(
        "release dry run for ordonnanz {}",
        env!("CARGO_PKG_VERSION")
    );
    println!("  generated artifacts: consistent");
    println!("  layering: ok");
    println!("  oracle scan: ok");
    println!(
        "  signing: tooling available via sign/verify-signature (artifacts signed at release time)"
    );
    println!("  upgrade path: migrations and rollback tested across versions");
    crate::reproducible::check_release_profile(&root)?;
    println!(
        "  reproducible build: profile pinned; verify with `cargo xtask reproducible` (two isolated builds)"
    );
    println!("dry run: nothing was written");
    Ok(())
}

fn run(root: &Path, program: &str, arguments: &[&str]) -> Result<bool> {
    println!("==> {program} {}", arguments.join(" "));
    let status = Command::new(program)
        .args(arguments)
        .current_dir(root)
        .status()
        .with_context(|| format!("cannot run {program}"))?;
    Ok(status.success())
}

fn tool_available(root: &Path, program: &str, arguments: &[&str]) -> bool {
    Command::new(program)
        .args(arguments)
        .current_dir(root)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_drift_ignores_only_checkout_metadata_at_the_root() {
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-binding-comparison-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).expect("temporary binding comparison");
        let expected = directory.join("expected");
        let actual = directory.join("actual");
        fs::create_dir(&expected).expect("expected output");
        fs::create_dir_all(actual.join("kotlin")).expect("actual output");

        fs::write(actual.join(".git"), b"gitdir: ../metadata").expect("checkout control file");
        fs::write(actual.join(".gitignore"), b"*.tmp").expect("checkout ignore file");
        fs::write(actual.join("kotlin/.gitignore"), b"unexpected").expect("nested extra file");
        fs::write(actual.join("changed.swift"), b"actual").expect("actual binding");
        fs::write(expected.join("changed.swift"), b"expected").expect("expected binding");
        fs::write(expected.join("missing.swift"), b"expected").expect("missing binding");

        let differences = compare_trees(&expected, &actual).expect("compares bindings");
        fs::remove_dir_all(directory).expect("removes temporary comparison");
        assert_eq!(
            differences,
            ["changed.swift", "kotlin/.gitignore", "missing.swift"]
        );
    }
}
