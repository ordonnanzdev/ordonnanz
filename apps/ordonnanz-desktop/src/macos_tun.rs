//! macOS privileged utun helper lifecycle for the desktop host.
//!
//! The helper binary lives beside the desktop executable inside the app bundle. The first
//! TUN use installs it once with the standard macOS administrator authorization prompt as a
//! persistent system LaunchDaemon (`/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper`
//! plus `/Library/LaunchDaemons/org.ordonnanz.tun-helper.<uid>.plist`). The daemon runs the
//! helper as root, exposes an owner-only socket for the invoking uid, creates a utun
//! interface and enforces routes/PF/DNS for the unprivileged core. The helper stays resident
//! across app launches and reboots, so normal connects/reconnects never ask for administrator
//! authorization again; only installing or updating the helper binary does.

use std::path::{Path, PathBuf};

/// Resolve the privileged helper socket path.
///
/// On macOS this is a stable per-user system runtime socket so the persistent LaunchDaemon
/// can own it across app launches and reboots.
pub fn helper_socket_path(_control_socket: &Path) -> PathBuf {
    if let Some(value) =
        std::env::var_os("ORDONNANZ_HELPER_SOCKET").filter(|value| !value.is_empty())
    {
        return PathBuf::from(value);
    }
    #[cfg(target_os = "macos")]
    {
        let uid = current_uid();
        PathBuf::from(format!("/var/run/ordonnanz/helper-{uid}.sock"))
    }
    #[cfg(not(target_os = "macos"))]
    _control_socket.with_file_name("helper.sock")
}

#[cfg(all(target_os = "macos", not(test)))]
const HELPER_LABEL_PREFIX: &str = "org.ordonnanz.tun-helper";
#[cfg(all(target_os = "macos", not(test)))]
const HELPER_INSTALL_PATH: &str = "/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper";

#[cfg(target_os = "macos")]
fn current_uid() -> u32 {
    // SAFETY: getuid has no arguments or preconditions. Never fall back to a
    // different helper socket when the system is too busy to launch a process.
    unsafe { libc::getuid() }
}

#[cfg(all(target_os = "macos", not(test)))]
fn helper_label(uid: u32) -> String {
    format!("{HELPER_LABEL_PREFIX}.{uid}")
}

#[cfg(all(target_os = "macos", not(test)))]
fn helper_plist_path(uid: u32) -> String {
    format!("/Library/LaunchDaemons/{}.plist", helper_label(uid))
}

#[cfg(all(target_os = "macos", not(test)))]
fn helper_log_path(uid: u32) -> String {
    format!("/var/log/ordonnanz-helper-{uid}.log")
}

#[cfg(all(target_os = "macos", not(test)))]
fn helper_fingerprint(path: &Path) -> Result<String, String> {
    use sha2::{Digest as _, Sha256};
    let bytes = std::fs::read(path)
        .map_err(|_| "cannot read the privileged TUN helper binary".to_string())?;
    let digest = Sha256::digest(&bytes);
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    Ok(text)
}

#[cfg(all(target_os = "macos", not(test)))]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(all(target_os = "macos", not(test)))]
fn launch_daemon_plist(
    label: &str,
    helper: &str,
    socket_path: &str,
    uid: u32,
    log_path: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{helper}</string>
    <string>{socket}</string>
    <string>{uid}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>/dev/null</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        helper = xml_escape(helper),
        socket = xml_escape(socket_path),
        uid = uid,
        log = xml_escape(log_path),
    )
}

#[cfg(all(target_os = "macos", not(test)))]
fn helper_installed_current(
    bundle_helper: &Path,
    stable_helper: &str,
    plist_path: &str,
    label: &str,
    socket_path: &str,
    uid: u32,
) -> bool {
    let Ok(bundle_hash) = helper_fingerprint(bundle_helper) else {
        return false;
    };
    let Ok(installed_hash) = helper_fingerprint(Path::new(stable_helper)) else {
        return false;
    };
    if bundle_hash != installed_hash {
        return false;
    }
    let Ok(plist) = std::fs::read_to_string(plist_path) else {
        return false;
    };
    plist.contains(label)
        && plist.contains(&xml_escape(stable_helper))
        && plist.contains(&xml_escape(socket_path))
        && plist.contains(&format!("<string>{uid}</string>"))
}

#[cfg(any(target_os = "macos", test))]
fn allow_setup(explicit: bool, plist_missing: bool, socket_missing: bool) -> bool {
    explicit || (plist_missing && socket_missing)
}

#[cfg(target_os = "macos")]
fn wait_for_helper(socket_path: &Path, timeout: std::time::Duration) -> bool {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + timeout;
    loop {
        if UnixStream::connect(socket_path).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Reuse the installed service. Only first setup or explicit repair may elevate.
#[cfg(all(target_os = "macos", not(test)))]
pub fn ensure_helper_running(socket_path: &Path, explicit: bool) -> Result<(), String> {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    static SETUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = SETUP.lock().map_err(|_| "TUN helper setup unavailable")?;
    let executable = std::env::current_exe()
        .map_err(|_| "cannot locate the desktop app executable".to_string())?;
    let bundle_helper = executable
        .parent()
        .ok_or_else(|| "desktop app executable has no parent folder".to_string())?
        .join("ordonnanz-helper");
    if !bundle_helper.is_file() {
        return Err(
            "the privileged TUN helper binary is missing from the app bundle; reinstall ordonnanz"
                .to_string(),
        );
    }
    let uid = current_uid();
    let stable_helper = HELPER_INSTALL_PATH;
    let label = helper_label(uid);
    let plist_path = helper_plist_path(uid);
    let log_path = helper_log_path(uid);
    let socket_text = socket_path.to_string_lossy();
    let bundle_text = bundle_helper.to_string_lossy();

    if helper_installed_current(
            &bundle_helper,
            stable_helper,
            &plist_path,
            &label,
            &socket_text,
            uid,
        )
        // launchd may still be recreating the socket. A failed connection
        // alone is never permission to unload the running network service.
        && wait_for_helper(socket_path, Duration::from_secs(5))
    {
        return Ok(());
    }

    let missing = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    if !allow_setup(
        explicit,
        missing(Path::new(&plist_path)),
        missing(socket_path),
    ) {
        return Err("The installed TUN helper is not ready or needs an update. Retry, or use Permissions → Install TUN helper once while disconnected.".into());
    }

    let plist = launch_daemon_plist(&label, stable_helper, &socket_text, uid, &log_path);
    let command = format!(
        "/bin/launchctl bootout system/{label} >/dev/null 2>&1 || true; /bin/launchctl remove {label} >/dev/null 2>&1 || true; /bin/launchctl remove {legacy} >/dev/null 2>&1 || true; /bin/mkdir -p /Library/PrivilegedHelperTools /var/run/ordonnanz; /bin/chmod 0755 /Library/PrivilegedHelperTools /var/run/ordonnanz; /bin/cp {bundle} {stable}; /usr/sbin/chown root:wheel {stable}; /bin/chmod 0755 {stable}; /bin/rm -f {log}; /usr/bin/touch {log}; /bin/chmod 0644 {log}; /usr/bin/printf '%s' {plist_content} > {plist}; /usr/sbin/chown root:wheel {plist}; /bin/chmod 0644 {plist}; /bin/launchctl enable system/{label}; /bin/launchctl bootstrap system {plist}; /bin/launchctl kickstart -k system/{label}",
        label = shell_quote(&label),
        legacy = shell_quote(HELPER_LABEL_PREFIX),
        bundle = shell_quote(&bundle_text),
        stable = shell_quote(stable_helper),
        log = shell_quote(&log_path),
        plist_content = shell_quote(&plist),
        plist = shell_quote(&plist_path),
    );
    let apple_script = format!(
        "do shell script {} with administrator privileges",
        apple_script_quote(&command)
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", &apple_script])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "cannot show the administrator authorization prompt".to_string())?;
    if !output.status.success() {
        let detail = redacted_helper_log(Path::new(&log_path), socket_path);
        return Err(match detail {
            Some(detail) => format!(
                "administrator authorization was cancelled or the one-time TUN helper setup failed: {detail}"
            ),
            None => {
                "administrator authorization was cancelled or the one-time TUN helper setup failed"
                    .to_string()
            }
        });
    }
    if wait_for_helper(socket_path, Duration::from_secs(10)) {
        return Ok(());
    }
    let detail = redacted_helper_log(Path::new(&log_path), socket_path);
    Err(match detail {
        Some(detail) => {
            format!("the privileged TUN helper did not start after the one-time setup: {detail}")
        }
        None => "the privileged TUN helper did not start after the one-time setup".to_string(),
    })
}

#[cfg(all(target_os = "macos", not(test)))]
fn redacted_helper_log(log_path: &Path, socket_path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(log_path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut cleaned = trimmed.replace('\n', " ");
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            cleaned = cleaned.replace(&home, "~");
        }
    }
    let socket_text = socket_path.to_string_lossy();
    cleaned = cleaned.replace(socket_text.as_ref(), "<runtime>");
    let bounded: String = cleaned.chars().take(240).collect();
    Some(bounded)
}

/// Trigger the macOS Local Network privacy prompt for the TUN mode.
///
/// macOS records Local Network permission per application and shows the prompt the first
/// time the app sends local-network traffic. A small UDP probe to the default gateway,
/// broadcast and mDNS multicast gives the system that first access attempt without needing
/// any external server.
#[cfg(all(target_os = "macos", not(test)))]
pub fn request_local_network_permission() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};

    let Ok(socket) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return;
    };
    let _ = socket.set_broadcast(true);
    let payload = [0_u8; 8];
    let _ = socket.send_to(
        &payload,
        SocketAddrV4::new(Ipv4Addr::new(255, 255, 255, 255), 9),
    );
    let _ = socket.send_to(
        &payload,
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353),
    );
    if let Ok(Some(IpAddr::V4(gateway))) = ordonnanz_platform::macos::default_route_gateway() {
        let _ = socket.send_to(&payload, SocketAddrV4::new(gateway, 9));
    }
}

/// Open System Settings at Privacy & Security > Local Network.
///
/// # Errors
///
/// Returns an error when macOS refuses to open the settings URL.
#[cfg(all(target_os = "macos", not(test)))]
pub fn open_local_network_settings() -> Result<(), String> {
    use std::process::Command;

    let targets = [
        "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocalNetwork",
        "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork",
    ];
    for target in targets {
        if Command::new("/usr/bin/open")
            .arg(target)
            .status()
            .is_ok_and(|status| status.success())
        {
            return Ok(());
        }
    }
    Err("cannot open macOS Local Network privacy settings".to_string())
}

#[cfg(all(target_os = "macos", test))]
pub fn ensure_helper_running(_socket_path: &Path, _explicit: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(all(target_os = "macos", test))]
pub fn request_local_network_permission() {}

#[cfg(all(target_os = "macos", test))]
pub fn open_local_network_settings() -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn ensure_helper_running(_socket_path: &Path, _explicit: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn request_local_network_permission() {}

#[cfg(not(target_os = "macos"))]
pub fn open_local_network_settings() -> Result<(), String> {
    Ok(())
}

#[cfg(all(target_os = "macos", not(test)))]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(all(target_os = "macos", not(test)))]
fn apple_script_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_never_reinstalls_an_existing_helper_on_probe_failure() {
        for (plist_missing, socket_missing) in [(false, false), (false, true), (true, false)] {
            assert!(!allow_setup(false, plist_missing, socket_missing));
            assert!(allow_setup(true, plist_missing, socket_missing));
        }
        assert!(allow_setup(false, true, true));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reconnect_waits_for_launchd_to_restore_the_socket() {
        use std::os::unix::net::UnixListener;
        use std::time::Duration;
        let socket = std::env::temp_dir().join(format!("ord-wait-{}.sock", std::process::id()));
        assert!(!wait_for_helper(&socket, Duration::ZERO));
        let path = socket.clone();
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            UnixListener::bind(path).unwrap()
        });
        assert!(wait_for_helper(&socket, Duration::from_secs(3)));
        drop(server.join().unwrap());
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn helper_uses_the_same_uid_as_launchd_configuration() {
        let id = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .unwrap();
        assert_eq!(
            current_uid().to_string(),
            String::from_utf8(id.stdout).unwrap().trim()
        );
    }
}
