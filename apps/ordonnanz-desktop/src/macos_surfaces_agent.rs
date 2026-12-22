//! Headless macOS surfaces agent lifecycle.
//!
//! Invariants: the agent is a per-user LaunchAgent running the bundled desktop executable
//! with `--native-surfaces-agent`; it is installed only from an app bundle, contains no
//! credentials, and shares the single-writer ownership socket with the desktop host worker.
//! The agent keeps the daemon core available and keeps processing WidgetKit/Control Center
//! actions while the GUI host is closed; when launchd is unavailable the embedded host
//! worker remains the fallback.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

/// LaunchAgent label for the headless surfaces worker.
pub(crate) const AGENT_LABEL: &str = "org.ordonnanz.desktop.surfaces";
/// LaunchAgent plist filename in `~/Library/LaunchAgents`.
pub(crate) const AGENT_PLIST_NAME: &str = "org.ordonnanz.desktop.surfaces.plist";
/// Command-line flag that starts the headless surfaces worker.
pub(crate) const AGENT_FLAG: &str = "--native-surfaces-agent";

static AGENT_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether the launchd agent is installed and loaded for this session.
pub(crate) fn is_active() -> bool {
    AGENT_ACTIVE.load(Ordering::SeqCst)
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Render the per-user LaunchAgent plist for the given app executable and user home.
pub(crate) fn render_launch_agent_plist(executable: &Path, home: &Path) -> String {
    let executable = xml_escape(&executable.to_string_lossy());
    let home = xml_escape(&home.to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{AGENT_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{executable}</string>\n\
    <string>{AGENT_FLAG}</string>\n\
  </array>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>HOME</key>\n\
    <string>{home}</string>\n\
  </dict>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>ProcessType</key>\n\
  <string>Background</string>\n\
  <key>LimitLoadToSessionType</key>\n\
  <string>Aqua</string>\n\
  <key>StandardOutPath</key>\n\
  <string>/dev/null</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>/dev/null</string>\n\
</dict>\n\
</plist>\n"
    )
}

fn executable_is_app_bundle(executable: &Path) -> bool {
    executable
        .to_string_lossy()
        .contains(".app/Contents/MacOS/")
}

fn current_uid() -> Option<String> {
    let output = Command::new("/usr/bin/id").arg("-u").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let uid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if uid.is_empty() || !uid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(uid)
}

fn launchctl_loaded(uid: &str) -> bool {
    Command::new("/bin/launchctl")
        .args(["print", &format!("gui/{uid}/{AGENT_LABEL}")])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn write_plist(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&temp, contents)?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&temp, path)
}

#[cfg(target_os = "macos")]
fn bootstrap_agent(uid: &str, plist: &Path) -> bool {
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &format!("gui/{uid}/{AGENT_LABEL}")])
        .status();
    let target = format!("gui/{uid}");
    let status = Command::new("/bin/launchctl")
        .args(["bootstrap", &target])
        .arg(plist)
        .status();
    match status {
        Ok(status) if status.success() => {
            let _ = Command::new("/bin/launchctl")
                .args(["kickstart", "-k", &format!("gui/{uid}/{AGENT_LABEL}")])
                .status();
            true
        }
        _ => launchctl_loaded(uid),
    }
}

#[cfg(not(target_os = "macos"))]
fn bootstrap_agent(_uid: &str, _plist: &Path) -> bool {
    false
}

/// Install and start the headless surfaces LaunchAgent when running from the app bundle.
///
/// Returns true only when the launchd job is loaded; callers keep the embedded worker
/// fallback and the existing core shutdown policy when this returns false.
pub(crate) fn ensure_installed() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let Ok(executable) = std::env::current_exe() else {
        return false;
    };
    if !executable_is_app_bundle(&executable) {
        return false;
    }
    let Some(uid) = current_uid() else {
        return false;
    };
    let Some(home) = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    else {
        return false;
    };
    let launch_agents = home.join("Library").join("LaunchAgents");
    if let Err(error) = fs::create_dir_all(&launch_agents) {
        eprintln!(
            "ordonnanz-desktop: cannot create LaunchAgents directory for surfaces agent: {error}"
        );
        return false;
    }
    let plist_path = launch_agents.join(AGENT_PLIST_NAME);
    let contents = render_launch_agent_plist(&executable, &home);
    let up_to_date = fs::read_to_string(&plist_path)
        .map(|existing| existing == contents)
        .unwrap_or(false);
    let active = if !up_to_date {
        if let Err(error) = write_plist(&plist_path, &contents) {
            eprintln!("ordonnanz-desktop: cannot write surfaces agent plist: {error}");
            false
        } else {
            bootstrap_agent(&uid, &plist_path)
        }
    } else if launchctl_loaded(&uid) {
        true
    } else {
        bootstrap_agent(&uid, &plist_path)
    };
    AGENT_ACTIVE.store(active, Ordering::SeqCst);
    active
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_agent_plist_runs_the_headless_flag_and_keeps_alive() {
        let plist = render_launch_agent_plist(
            Path::new("/Applications/ordonnanz.app/Contents/MacOS/ordonnanz-desktop"),
            Path::new("/Users/tester"),
        );
        assert!(plist.contains(AGENT_LABEL));
        assert!(plist.contains(AGENT_FLAG));
        assert!(plist.contains("/Applications/ordonnanz.app/Contents/MacOS/ordonnanz-desktop"));
        assert!(plist.contains("<key>EnvironmentVariables</key>"));
        assert!(plist.contains("<string>/Users/tester</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<key>LimitLoadToSessionType</key>"));
        assert!(plist.contains("<string>Aqua</string>"));
        assert!(!plist.contains("password"));
    }

    #[test]
    fn launch_agent_plist_escapes_xml_path_characters() {
        let plist = render_launch_agent_plist(
            Path::new("/Users/tester/Apps & Tools/ordonnanz.app/Contents/MacOS/ordonnanz-desktop"),
            Path::new("/Users/tester"),
        );
        assert!(plist.contains("Apps &amp; Tools"));
        assert!(!plist.contains("Apps & Tools"));
    }

    #[test]
    fn only_app_bundle_executables_install_the_agent() {
        assert!(executable_is_app_bundle(Path::new(
            "/Applications/ordonnanz.app/Contents/MacOS/ordonnanz-desktop"
        )));
        assert!(!executable_is_app_bundle(Path::new(
            "/Users/tester/Projects/ordonnanz/target/debug/ordonnanz-desktop"
        )));
        assert!(!executable_is_app_bundle(Path::new(
            "/usr/local/bin/ordonnanz-desktop"
        )));
    }
}
