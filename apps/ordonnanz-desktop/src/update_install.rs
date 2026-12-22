//! Native update adapters. All paths originate in private host staging, never the webview.
use std::path::Path;
use std::process::{Command, Stdio};

const UNSUPPORTED: &str = "Use Save installer for this package format.";
const FAILED: &str = "Installation was canceled or failed.";

#[cfg(any(not(windows), test))]
fn installer(os: &str, package: &Path) -> Result<Command, &'static str> {
    let extension = package.extension().and_then(|value| value.to_str());
    let mut command = match (os, extension) {
        ("linux", Some("deb" | "rpm")) => {
            let mut command = Command::new("/usr/bin/pkexec");
            if extension == Some("deb") {
                command.args(["/usr/bin/dpkg", "--install"]);
            } else {
                command.args(["/usr/bin/rpm", "--upgrade"]);
            }
            command.arg(package);
            command
        }
        ("macos", Some("pkg")) => {
            let mut command = Command::new("/usr/bin/osascript");
            command.args(["-e", "on run argv", "-e",
                r#"do shell script "/usr/sbin/installer -pkg " & quoted form of (item 1 of argv) & " -target /" with administrator privileges"#,
                "-e", "end run"]).arg(package);
            command
        }
        _ => return Err(UNSUPPORTED),
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

#[cfg(any(windows, test))]
fn windows_adapter(package: &Path, digest: &str) -> Result<Command, &'static str> {
    if !matches!(
        package.extension().and_then(|ext| ext.to_str()),
        Some("exe" | "msi")
    ) || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(UNSUPPORTED);
    }
    let mut command = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    ordonnanz_platform::windows::hide_console_window(&mut command);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("update_install/windows.ps1"),
        ])
        .env("ORDONNANZ_INSTALL_MODE", "idle")
        .env("ORDONNANZ_STAGED_PACKAGE", package)
        .env("ORDONNANZ_DIGEST", digest)
        .env("ORDONNANZ_PARENT", std::process::id().to_string())
        .env(
            "ORDONNANZ_RELAUNCH",
            std::env::current_exe().map_err(|_| FAILED)?,
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

#[cfg(windows)]
pub(crate) fn schedule_windows(package: &Path, digest: &str) -> Result<(), &'static str> {
    let mut command = windows_adapter(package, digest)?;
    command.spawn().map_err(|_| FAILED)?;
    Ok(())
}

#[derive(Default)]
pub(crate) struct Installation {
    #[cfg(target_os = "macos")]
    swap: Option<macos::BundleSwap>,
}

impl Installation {
    pub(crate) fn commit(self) {
        #[cfg(target_os = "macos")]
        if let Some(swap) = self.swap {
            swap.commit();
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn install(package: &Path, version: &str) -> Result<Installation, &'static str> {
    let executable = std::env::current_exe().map_err(|_| FAILED)?;
    let installation = apply_package(package)?;
    verify_installed(executable, version)?;
    Ok(installation)
}

#[cfg(windows)]
pub(crate) fn install_windows_live(
    package: &Path,
    version: &str,
    digest: &str,
) -> Result<Installation, &'static str> {
    if !package.extension().is_some_and(|ext| ext == "exe") {
        return Err(UNSUPPORTED);
    }
    let executable = std::env::current_exe().map_err(|_| FAILED)?;
    let mut command = windows_adapter(package, digest)?;
    command.env("ORDONNANZ_INSTALL_MODE", "live");
    if !command.status().map_err(|_| FAILED)?.success() {
        return Err("Live installation failed. Use an installer with Live Update support.");
    }
    verify_installed(executable, version)?;
    Ok(Installation::default())
}

fn verify_installed(executable: std::path::PathBuf, version: &str) -> Result<(), &'static str> {
    let daemon = executable.with_file_name(format!("ordonnanzd{}", std::env::consts::EXE_SUFFIX));
    for (binary, argument, expected) in [
        (
            executable,
            "--ordonnanz-release-version",
            version.to_owned(),
        ),
        (daemon, "--version", format!("ordonnanzd {version}")),
    ] {
        let mut command = Command::new(binary);
        ordonnanz_platform::windows::hide_console_window(&mut command);
        let result = command.arg(argument).output().map_err(|_| FAILED)?;
        if !result.status.success() || String::from_utf8_lossy(&result.stdout).trim() != expected {
            return Err("The installed application and core versions could not be confirmed.");
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_package(package: &Path) -> Result<Installation, &'static str> {
    #[cfg(target_os = "macos")]
    if package.extension().is_some_and(|ext| ext == "dmg") {
        return macos::replace_bundle(package).map(|swap| Installation { swap: Some(swap) });
    }
    #[cfg(target_os = "macos")]
    if package.extension().is_some_and(|ext| ext == "pkg")
        && !Command::new("/usr/sbin/spctl")
            .args(["--assess", "--type", "install"])
            .arg(package)
            .output()
            .map_err(|_| FAILED)?
            .status
            .success()
    {
        return Err(FAILED);
    }
    let mut command = installer(std::env::consts::OS, package)?;
    if command.status().map_err(|_| FAILED)?.success() {
        Ok(Installation::default())
    } else {
        Err(FAILED)
    }
}

#[cfg(target_os = "macos")]
mod macos;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_passes_no_dynamic_values_as_script_text() {
        let path = Path::new("special $name.exe");
        let command = windows_adapter(path, &"a".repeat(64)).unwrap();
        assert!(
            command
                .get_args()
                .all(|arg| !arg.to_string_lossy().contains("$name"))
        );
        assert!(windows_adapter(Path::new("package.cmd"), &"a".repeat(64)).is_err());
        assert!(windows_adapter(path, "short").is_err());
    }

    #[test]
    fn linux_uses_fixed_programs_and_literal_arguments() {
        for (suffix, program, action) in [
            ("deb", "/usr/bin/dpkg", "--install"),
            ("rpm", "/usr/bin/rpm", "--upgrade"),
        ] {
            let path = format!("/private staging/update.{suffix}");
            let command = installer("linux", Path::new(&path)).unwrap();
            assert_eq!(command.get_program(), "/usr/bin/pkexec");
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                [program, action, &path]
            );
        }
        assert!(installer("linux", Path::new("other.exe")).is_err());
    }
}
