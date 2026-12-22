//! Dependency-direction enforcement.
//!
//! Two checks: crate edges from `cargo metadata`, and a source scan for environment reads
//! that would make tests non-hermetic. `cargo metadata` cannot see module-level imports, so
//! review still enforces those; the rules here catch the mistakes a script can prove.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

const REQUIRED_CRATES: &[&str] = &[
    "ordonnanz-agent",
    "ordonnanz-client-core",
    "ordonnanz-config",
    "ordonnanz-control",
    "ordonnanz-core",
    "ordonnanz-dns",
    "ordonnanz-ipc",
    "ordonnanz-lsp",
    "ordonnanz-observe",
    "ordonnanz-platform",
    "ordonnanz-protocols",
    "ordonnanz-route",
    "ordonnanz-server-core",
    "ordonnanz-testkit",
    "ordonnanz-transport",
];

const APP_PACKAGES: &[&str] = &["ordonnanz-cli", "ordonnanz-daemon", "ordonnanz-server"];

const FORBIDDEN_EDGES: &[(&str, &[&str])] = &[
    (
        "ordonnanz-protocols",
        &[
            "ordonnanz-route",
            "ordonnanz-dns",
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-control",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-transport",
        &[
            "ordonnanz-route",
            "ordonnanz-dns",
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-control",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-route",
        &[
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-control",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-dns",
        &[
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-control",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-client-core",
        &[
            "ordonnanz-server-core",
            "ordonnanz-control",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-server-core",
        &["ordonnanz-client-core", "ordonnanz-platform"],
    ),
    (
        "ordonnanz-config",
        // `ordonnanz-route` is deliberately absent: analysis reuses the real matcher
        // (ADR-0009). Every inversion, including route -> config, stays forbidden.
        &[
            "ordonnanz-protocols",
            "ordonnanz-transport",
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-lsp",
        &[
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-platform",
        ],
    ),
    (
        "ordonnanz-ipc",
        &[
            "ordonnanz-client-core",
            "ordonnanz-server-core",
            "ordonnanz-platform",
        ],
    ),
];

const ENV_READS: &[&str] = &["std::env::var", "env::var(", "std::env::args", "env::args("];

/// Return every violation of the layering rules.
pub fn check(root: &Path) -> Result<Vec<String>> {
    let metadata = metadata(root)?;
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .context("cargo metadata reported no packages")?;

    let mut violations = Vec::new();
    let mut names: BTreeSet<&str> = BTreeSet::new();
    for package in packages {
        if let Some(name) = package.get("name").and_then(serde_json::Value::as_str) {
            names.insert(name);
        }
    }
    for required in REQUIRED_CRATES {
        if !names.contains(required) {
            violations.push(format!(
                "required crate `{required}` is missing from the workspace"
            ));
        }
    }

    for package in packages {
        let Some(name) = package.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let manifest = package
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let is_app = manifest.contains("/apps/") || manifest.contains("\\apps\\");
        let Some(dependencies) = package
            .get("dependencies")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };

        for dependency in dependencies {
            let Some(dependency_name) = dependency.get("name").and_then(serde_json::Value::as_str)
            else {
                continue;
            };

            if let Some((_, forbidden)) = FORBIDDEN_EDGES.iter().find(|(from, _)| *from == name) {
                if forbidden.contains(&dependency_name) {
                    violations.push(format!("`{name}` must not depend on `{dependency_name}`"));
                }
            }

            if name == "ordonnanz-core" && dependency_name.starts_with("ordonnanz-") {
                violations.push(format!(
                    "`ordonnanz-core` must not depend on `{dependency_name}`; it is the bottom of the graph"
                ));
            }

            if dependency_name == "ordonnanz-platform" && !is_app {
                violations.push(format!(
                    "`{name}` depends on `ordonnanz-platform`; only apps may choose a platform"
                ));
            }

            if APP_PACKAGES.contains(&dependency_name) && !is_app {
                violations.push(format!(
                    "`{name}` depends on the app `{dependency_name}`; apps are composition roots"
                ));
            }
        }
    }

    let crates_directory = root.join("crates");
    for path in rust_files(&crates_directory)? {
        let source =
            fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let shown = path.strip_prefix(root).unwrap_or(&path);
        for (index, line) in source.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            for pattern in ENV_READS {
                if line.contains(pattern) {
                    violations.push(format!(
                        "{}:{}: crate code must not read the environment (`{pattern}`); pass configuration in",
                        shown.display(),
                        index + 1
                    ));
                }
            }
        }
    }

    Ok(violations)
}

fn metadata(root: &Path) -> Result<serde_json::Value> {
    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .context("cannot run cargo metadata")?;
    if !output.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    serde_json::from_slice(&output.stdout).context("cargo metadata produced invalid JSON")
}

fn rust_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![directory.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries =
            fs::read_dir(&current).with_context(|| format!("cannot read {}", current.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("cannot read an entry of {}", current.display()))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    Ok(files)
}
