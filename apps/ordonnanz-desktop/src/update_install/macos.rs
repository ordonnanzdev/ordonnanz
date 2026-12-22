//! Mount an authenticated disk image read-only and atomically exchange complete bundles.
use super::{FAILED, UNSUPPORTED};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

const ROLLBACK_NAME: &str = "ordonnanz.app.rollback";

fn run(command: &mut Command) -> Result<(), &'static str> {
    if command.output().map_err(|_| FAILED)?.status.success() {
        Ok(())
    } else {
        Err(FAILED)
    }
}

fn exchange(first: &Path, second: &Path) -> Result<(), &'static str> {
    let a = CString::new(first.as_os_str().as_bytes()).map_err(|_| FAILED)?;
    let b = CString::new(second.as_os_str().as_bytes()).map_err(|_| FAILED)?;
    // SAFETY: both owned NUL-terminated paths remain alive for the synchronous swap.
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } == 0 {
        Ok(())
    } else {
        Err(FAILED)
    }
}

/// Hold the original bundle until version and transport readiness checks finish.
pub(super) struct BundleSwap {
    bundle: std::path::PathBuf,
    backup: Option<tempfile::TempDir>,
}

impl BundleSwap {
    pub(super) fn commit(mut self) {
        self.backup.take();
    }
}

impl Drop for BundleSwap {
    fn drop(&mut self) {
        if let Some(backup) = self.backup.take() {
            if exchange(&self.bundle, &backup.path().join(ROLLBACK_NAME)).is_err() {
                let _ = backup.keep();
                eprintln!("ordonnanz: automatic bundle rollback failed");
            }
        }
    }
}

pub(super) fn replace_bundle(package: &Path) -> Result<BundleSwap, &'static str> {
    let exe = std::env::current_exe().map_err(|_| FAILED)?;
    let bundle = exe.ancestors().nth(3).ok_or(UNSUPPORTED)?;
    if !bundle.ends_with("ordonnanz.app") || !exe.ends_with("Contents/MacOS/ordonnanz-desktop") {
        return Err(UNSUPPORTED);
    }
    // Keep a private verification copy outside Applications. A cross-volume
    // exchange fails without modifying the installed bundle.
    let stage = tempfile::Builder::new()
        .prefix("ordonnanz-update-")
        .suffix(".noindex")
        .tempdir()
        .map_err(|_| FAILED)?;
    let candidate = stage.path().join("ordonnanz.app");
    let mount = tempfile::tempdir().map_err(|_| FAILED)?;
    run(Command::new("/usr/bin/hdiutil")
        .args([
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
        ])
        .arg(mount.path())
        .arg(package))?;
    let source = mount.path().join("ordonnanz.app");
    let copied = if source.is_dir() && !source.is_symlink() {
        run(Command::new("/usr/bin/ditto").arg(source).arg(&candidate))
    } else {
        Err(FAILED)
    };
    run(Command::new("/usr/bin/hdiutil")
        .arg("detach")
        .arg(mount.path()))?;
    copied?;
    if !candidate.join("Contents/MacOS/ordonnanzd").is_file()
        || !candidate.join("Contents/MacOS/ordonnanz-desktop").is_file()
    {
        return Err(FAILED);
    }
    run(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--strict",
            "--deep",
            "-R=identifier org.ordonnanz.desktop",
        ])
        .arg(&candidate))?;
    run(Command::new("/usr/sbin/spctl")
        .args(["--assess", "--type", "execute"])
        .arg(&candidate))?;
    swap_verified_bundle(bundle, stage)
}

fn swap_verified_bundle(
    bundle: &Path,
    stage: tempfile::TempDir,
) -> Result<BundleSwap, &'static str> {
    // Never leave a second discoverable widget host, even if rollback fails.
    let rollback = stage.path().join(ROLLBACK_NAME);
    std::fs::rename(stage.path().join("ordonnanz.app"), &rollback).map_err(|_| FAILED)?;
    exchange(bundle, &rollback)?;
    Ok(BundleSwap {
        bundle: bundle.to_owned(),
        backup: Some(stage),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uncommitted_bundle_swaps_roll_back() {
        for commit in [false, true] {
            let base = tempfile::tempdir().unwrap();
            let backup = tempfile::tempdir_in(base.path()).unwrap();
            let bundle = base.path().join("ordonnanz.app");
            let stage = backup.path().to_owned();
            std::fs::write(&bundle, b"old").unwrap();
            std::fs::write(stage.join("ordonnanz.app"), b"new").unwrap();
            let swap = swap_verified_bundle(&bundle, backup).unwrap();
            assert!(!stage.join("ordonnanz.app").exists());
            assert_eq!(std::fs::read(stage.join(ROLLBACK_NAME)).unwrap(), b"old");
            if commit {
                swap.commit();
            } else {
                drop(swap);
            }
            assert!(!stage.exists());
            assert_eq!(
                std::fs::read(bundle).unwrap(),
                if commit { b"new" } else { b"old" }
            );
        }
    }

    #[test]
    fn swaps_whole_bundles_and_preserves_original_on_failure() {
        let directory = tempfile::tempdir().unwrap();
        let old = directory.path().join("old.app");
        let new = directory.path().join("new.app");
        std::fs::create_dir(&old).unwrap();
        std::fs::write(old.join("main"), b"old").unwrap();
        assert!(exchange(&old, &new).is_err());
        std::fs::create_dir(&new).unwrap();
        std::fs::write(new.join("main"), b"new").unwrap();
        exchange(&old, &new).unwrap();
        assert_eq!(std::fs::read(old.join("main")).unwrap(), b"new");
        assert_eq!(std::fs::read(new.join("main")).unwrap(), b"old");
    }
}
