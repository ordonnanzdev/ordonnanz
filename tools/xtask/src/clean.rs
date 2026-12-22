//! Build-artifact cleanup.
//!
//! Only regenerable, gitignored outputs are removed: `target/`, UI `dist/` bundles, native
//! app `.build/` trees, Android Gradle/build trees and `.DS_Store` files. Source, `.git`,
//! `.local`, `.opencode`, `node_modules` and the read-only
//! `examples/specs/full-core-spec/repos` reference tree are never touched.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::generate;

/// Default automatic cleanup budget in MiB for guarded build commands.
const DEFAULT_BUDGET_MB: u64 = 10 * 1024;
const MIB: u64 = 1024 * 1024;

/// Top-level regenerable build outputs relative to the workspace root.
const REGENERABLE_PATHS: &[&str] = &[
    "target",
    "ui/panel/dist",
    "ui/desktop/dist",
    "ui/web/dist",
    "apps/ordonnanz-desktop/macos/NetworkExtension/.build",
    "apps/ordonnanz-desktop/macos/Widgets/.build",
    "bindings/android/.gradle",
    "bindings/android/build",
    "bindings/android/app/build",
];

/// Rebuildable caches trimmed first by the automatic budget guard. They are pure
/// compiler caches and can be regenerated without recompiling dependency artifacts.
const CACHE_TRIM_PATHS: &[&str] = &["target/debug/incremental", "target/release/incremental"];

/// Compiled output groups removed in order if caches alone do not restore the budget.
/// Debug artifacts go before release artifacts so an installed/release build stays cached.
const PROFILE_TRIM_PATHS: &[&str] = &["target/debug", "target/release"];

/// Directories that are never scanned for `.DS_Store` files or removed.
const PROTECTED_DIRS: &[&str] = &[
    ".git",
    ".local",
    ".opencode",
    "node_modules",
    "examples/specs/full-core-spec/repos",
];

struct PlanEntry {
    path: PathBuf,
    bytes: u64,
}

struct Plan {
    entries: Vec<PlanEntry>,
    total_bytes: u64,
}

/// Handle `cargo xtask clean [--dry-run] [--if-over-mb <N>]`.
pub fn run(arguments: &[String]) -> Result<()> {
    let root = generate::workspace_root();
    let mut dry_run = false;
    let mut if_over_mb: Option<u64> = None;
    let mut index = 1;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--dry-run" => dry_run = true,
            "--if-over-mb" => {
                let Some(value) = arguments.get(index + 1) else {
                    bail!("--if-over-mb requires a value in MiB");
                };
                let parsed = value
                    .parse::<u64>()
                    .with_context(|| format!("invalid --if-over-mb value `{value}`"))?;
                if_over_mb = Some(parsed);
                index += 1;
            }
            other => bail!("unknown clean argument `{other}` (try `cargo xtask help`)"),
        }
        index += 1;
    }
    clean_with(&root, dry_run, if_over_mb)
}

/// Run `cargo <command> <arguments...>` in the workspace root.
pub fn cargo_passthrough(command: &str, arguments: &[String]) -> Result<()> {
    let root = generate::workspace_root();
    println!("==> cargo {command} {}", arguments.join(" "));
    let status = Command::new("cargo")
        .arg(command)
        .args(arguments)
        .current_dir(&root)
        .status()
        .with_context(|| format!("cannot run `cargo {command}`"))?;
    if !status.success() {
        bail!("cargo {command} failed");
    }
    Ok(())
}

/// Remove build artifacts when their combined size exceeds the configured budget.
///
/// The budget is read from `ORDONNANZ_CLEAN_BUDGET_MB` (default 10240 MiB). Running this
/// after guarded xtask build commands keeps local `target/` trees from growing without bound.
pub fn auto_cleanup(root: &Path) -> Result<()> {
    let budget_mb = std::env::var("ORDONNANZ_CLEAN_BUDGET_MB")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_BUDGET_MB);
    enforce_budget(root, budget_mb)
}

fn clean_with(root: &Path, dry_run: bool, if_over_mb: Option<u64>) -> Result<()> {
    let plan = build_plan(root)?;
    if let Some(limit_mb) = if_over_mb {
        let limit = limit_mb.saturating_mul(MIB);
        if plan.total_bytes <= limit {
            println!(
                "==> clean: {} of build artifacts, within {limit_mb} MiB budget; nothing removed",
                format_bytes(plan.total_bytes)
            );
            return Ok(());
        }
    }
    if plan.entries.is_empty() {
        println!("==> clean: no build artifacts to remove");
        return Ok(());
    }
    for entry in &plan.entries {
        let shown = entry.path.strip_prefix(root).unwrap_or(&entry.path);
        let verb = if dry_run { "would remove" } else { "removing" };
        println!(
            "    {verb} {} ({})",
            shown.display(),
            format_bytes(entry.bytes)
        );
    }
    if dry_run {
        println!(
            "==> clean --dry-run: would remove {} across {} path(s)",
            format_bytes(plan.total_bytes),
            plan.entries.len()
        );
        return Ok(());
    }
    remove_plan(&plan)?;
    println!(
        "==> clean: removed {} across {} path(s)",
        format_bytes(plan.total_bytes),
        plan.entries.len()
    );
    Ok(())
}

fn enforce_budget(root: &Path, budget_mb: u64) -> Result<()> {
    let limit = budget_mb.saturating_mul(MIB);
    let initial = build_plan(root)?;
    if initial.total_bytes <= limit {
        return Ok(());
    }
    let total = initial.total_bytes;
    let mut removed: Vec<PlanEntry> = Vec::new();
    let stages: [&[&str]; 2] = [CACHE_TRIM_PATHS, PROFILE_TRIM_PATHS];
    for stage in stages {
        if build_plan(root)?.total_bytes <= limit {
            break;
        }
        for relative in stage {
            trim_entry(root, relative, &mut removed)?;
            if build_plan(root)?.total_bytes <= limit {
                break;
            }
        }
    }
    let mut remaining = build_plan(root)?;
    if remaining.total_bytes > limit {
        for entry in &remaining.entries {
            removed.push(PlanEntry {
                path: entry.path.clone(),
                bytes: entry.bytes,
            });
        }
        remove_plan(&remaining)?;
        remaining = build_plan(root)?;
    }
    prune_empty_target(root);
    let removed_bytes = removed
        .iter()
        .fold(0u64, |total, entry| total.saturating_add(entry.bytes));
    println!(
        "==> clean: build artifacts reached {} (budget {budget_mb} MiB); trimmed {} across {} path(s), {} remains",
        format_bytes(total),
        format_bytes(removed_bytes),
        removed.len(),
        format_bytes(remaining.total_bytes)
    );
    Ok(())
}

fn trim_entry(root: &Path, relative: &str, removed: &mut Vec<PlanEntry>) -> Result<()> {
    let path = root.join(relative);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(());
    }
    let bytes = path_bytes(&path);
    remove_entry(&path)?;
    println!("    trimmed {relative} ({})", format_bytes(bytes));
    removed.push(PlanEntry { path, bytes });
    Ok(())
}

fn prune_empty_target(root: &Path) {
    let target = root.join("target");
    if fs::read_dir(&target).is_ok_and(|mut entries| entries.next().is_none()) {
        let _ = fs::remove_dir(&target);
    }
}

fn build_plan(root: &Path) -> Result<Plan> {
    let mut paths = Vec::new();
    for relative in REGENERABLE_PATHS {
        let path = root.join(relative);
        if fs::symlink_metadata(&path).is_ok() {
            paths.push(path);
        }
    }
    collect_ds_store(root, root, &mut paths)?;
    paths.sort();
    paths.dedup();
    let mut entries = Vec::with_capacity(paths.len());
    let mut total_bytes = 0u64;
    for path in paths {
        let bytes = path_bytes(&path);
        total_bytes = total_bytes.saturating_add(bytes);
        entries.push(PlanEntry { path, bytes });
    }
    Ok(Plan {
        entries,
        total_bytes,
    })
}

fn collect_ds_store(root: &Path, directory: &Path, output: &mut Vec<PathBuf>) -> Result<()> {
    let entries =
        fs::read_dir(directory).with_context(|| format!("cannot read {}", directory.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot read {}", directory.display()))?;
        let name = entry.file_name();
        let path = entry.path();
        if name == ".DS_Store" {
            output.push(path);
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("cannot stat {}", path.display()))?;
        if metadata.is_dir() {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if should_skip_dir(&relative) {
                continue;
            }
            collect_ds_store(root, &path, output)?;
        }
    }
    Ok(())
}

fn should_skip_dir(relative: &str) -> bool {
    REGENERABLE_PATHS
        .iter()
        .chain(PROTECTED_DIRS.iter())
        .any(|skipped| {
            relative == *skipped
                || relative
                    .strip_prefix(skipped)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

fn path_bytes(path: &Path) -> u64 {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return 0;
    };
    if metadata.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                total = total.saturating_add(path_bytes(&entry.path()));
            }
        }
        total
    } else {
        metadata.len()
    }
}

fn remove_plan(plan: &Plan) -> Result<()> {
    for entry in &plan.entries {
        remove_entry(&entry.path)?;
    }
    Ok(())
}

fn remove_entry(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot stat {}", path.display()));
        }
    };
    if metadata.file_type().is_symlink() || metadata.is_file() {
        fs::remove_file(path).with_context(|| format!("cannot remove {}", path.display()))?;
    } else {
        fs::remove_dir_all(path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{}.{:02} GiB", bytes / GIB, (bytes % GIB) * 100 / GIB)
    } else if bytes >= MIB {
        format!("{}.{:02} MiB", bytes / MIB, (bytes % MIB) * 100 / MIB)
    } else if bytes >= KIB {
        format!("{}.{:02} KiB", bytes / KIB, (bytes % KIB) * 100 / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture_root(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        std::env::temp_dir().join(format!(
            "ordonnanz-xtask-clean-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn write_file(root: &Path, relative: &str, bytes: usize) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture directory");
        }
        fs::write(path, vec![0u8; bytes]).expect("write fixture file");
    }

    #[test]
    fn clean_removes_only_regenerable_outputs() {
        let root = fixture_root("scope");
        write_file(&root, "target/debug/app", 16);
        write_file(&root, "ui/panel/dist/index.js", 8);
        write_file(&root, "ui/desktop/dist/index.html", 4);
        write_file(&root, "ui/web/dist/index.html", 4);
        write_file(&root, "apps/ordonnanz-desktop/macos/Widgets/.build/out", 2);
        write_file(
            &root,
            "apps/ordonnanz-desktop/macos/NetworkExtension/.build/out",
            2,
        );
        write_file(&root, "bindings/android/app/build/out.apk", 10);
        write_file(&root, "bindings/android/.gradle/cache", 10);
        write_file(&root, ".DS_Store", 1);
        write_file(&root, "crates/app/.DS_Store", 1);
        write_file(&root, "src/main.rs", 20);
        write_file(&root, ".git/config", 5);
        write_file(&root, "node_modules/pkg/index.js", 5);
        write_file(&root, "examples/specs/full-core-spec/repos/upstream.rs", 5);
        write_file(&root, ".local/state/db", 5);
        write_file(&root, "bindings/android/local.properties", 5);

        let plan = build_plan(&root).expect("plan");
        assert!(plan.total_bytes > 0);
        remove_plan(&plan).expect("clean");

        for removed in [
            "target",
            "ui/panel/dist",
            "ui/desktop/dist",
            "ui/web/dist",
            "apps/ordonnanz-desktop/macos/Widgets/.build",
            "apps/ordonnanz-desktop/macos/NetworkExtension/.build",
            "bindings/android/app/build",
            "bindings/android/.gradle",
            ".DS_Store",
            "crates/app/.DS_Store",
        ] {
            assert!(!root.join(removed).exists(), "{removed} should be removed");
        }
        for kept in [
            "src/main.rs",
            ".git/config",
            "node_modules/pkg/index.js",
            "examples/specs/full-core-spec/repos/upstream.rs",
            ".local/state/db",
            "bindings/android/local.properties",
        ] {
            assert!(root.join(kept).exists(), "{kept} should be kept");
        }
        fs::remove_dir_all(&root).expect("remove fixture");
    }

    #[test]
    fn dry_run_and_budget_skip_leave_files_intact() {
        let root = fixture_root("budget");
        write_file(&root, "target/debug/app", 64);
        clean_with(&root, true, None).expect("dry run");
        assert!(root.join("target/debug/app").exists());
        clean_with(&root, false, Some(1)).expect("within budget");
        assert!(root.join("target/debug/app").exists());
        clean_with(&root, false, Some(0)).expect("over budget");
        assert!(!root.join("target").exists());
        enforce_budget(&root, 1).expect("no artifacts is within budget");
        fs::remove_dir_all(&root).expect("remove fixture");
    }

    #[test]
    fn enforce_budget_only_cleans_when_over_limit() {
        let root = fixture_root("enforce");
        write_file(&root, "target/debug/app", 2048);
        enforce_budget(&root, 1).expect("below budget");
        assert!(root.join("target/debug/app").exists());
        enforce_budget(&root, 0).expect("over budget");
        assert!(!root.join("target").exists());
        fs::remove_dir_all(&root).expect("remove fixture");
    }

    #[test]
    fn enforce_budget_trims_incremental_cache_before_compiled_artifacts() {
        let root = fixture_root("incremental");
        write_file(&root, "target/debug/incremental/cache", 1_200 * 1024);
        write_file(&root, "target/debug/deps/lib.rlib", 300 * 1024);
        write_file(&root, "target/release/app", 300 * 1024);
        enforce_budget(&root, 1).expect("trims incremental cache");
        assert!(!root.join("target/debug/incremental").exists());
        assert!(root.join("target/debug/deps/lib.rlib").exists());
        assert!(root.join("target/release/app").exists());
        fs::remove_dir_all(&root).expect("remove fixture");
    }

    #[test]
    fn enforce_budget_drops_debug_artifacts_before_release_artifacts() {
        let root = fixture_root("staged");
        write_file(&root, "target/debug/incremental/cache", 700 * 1024);
        write_file(&root, "target/debug/deps/lib.rlib", 700 * 1024);
        write_file(&root, "target/release/app", 700 * 1024);
        enforce_budget(&root, 1).expect("trims debug artifacts");
        assert!(!root.join("target/debug").exists());
        assert!(root.join("target/release/app").exists());
        fs::remove_dir_all(&root).expect("remove fixture");
    }
}
