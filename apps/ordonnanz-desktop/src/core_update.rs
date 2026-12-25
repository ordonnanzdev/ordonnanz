//! Detect and safely update an outdated running or per-user installed core.
//!
//! Invariants: an active connection is disconnected before any core executable is replaced,
//! old app-managed cores are stopped only after they match their ownership record, a per-user
//! core installation is refreshed only when one already exists, and a previously connected
//! profile is reconnected only after the restarted core reports the bundled version and size.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::StatusResponse;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::bridge::{BridgeError, DesktopBridge};
use crate::core::{CoreStart, CoreSupervisor};
use crate::core_install;

const STOP_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

static APPLY_LOCK: Mutex<()> = Mutex::new(());

/// Version and executable size of one core build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreBuild {
    /// Semantic version reported by the core binary.
    pub version: String,
    /// Size in bytes of the core executable.
    pub bytes: u64,
}

/// Core versions and size check visible to the Connection screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreUpdateStatus {
    /// Version of the running desktop application.
    pub app_version: String,
    /// Version of the core shipped beside the desktop application.
    pub bundled_version: Option<String>,
    /// Size in bytes of the core shipped beside the desktop application.
    pub bundled_bytes: Option<u64>,
    /// Version reported by the running core, when it reports one.
    pub running_version: Option<String>,
    /// Executable size reported by the running core, when known.
    pub running_bytes: Option<u64>,
    /// Whether the control socket answered.
    pub core_running: bool,
    /// Whether the running core differs from the bundled core in version or size.
    pub running_core_stale: bool,
    /// Whether the running core is owned by this app and can be restarted automatically.
    pub running_core_managed: bool,
    /// Whether a per-user core installation exists.
    pub installed_core_present: bool,
    /// Version of the per-user installed core, when it reports one.
    pub installed_version: Option<String>,
    /// Size in bytes of the per-user installed core executable, when present.
    pub installed_bytes: Option<u64>,
    /// Whether the per-user installed core differs from the bundled core.
    pub installed_core_stale: bool,
    /// Whether an update action is available.
    pub update_available: bool,
    /// Whether the app can perform the update automatically.
    pub can_apply: bool,
    /// Plain-language note when the update is unavailable or needs a manual restart.
    pub detail: Option<String>,
}

/// Result of an automatic core update run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoreUpdateOutcome {
    /// Whether anything was installed or restarted.
    pub updated: bool,
    /// Whether the core was promoted live without disconnecting the active session.
    pub live_updated: bool,
    /// Whether a connection was active or starting before the update.
    pub was_connected: bool,
    /// Whether the previous connection was reconnected after the update.
    pub reconnected: bool,
    /// Whether the per-user core files were refreshed.
    pub installed_core_updated: bool,
    /// Why reconnecting did not complete, when it failed.
    pub reconnect_error: Option<String>,
}

fn update_error(message: impl Into<String>) -> BridgeError {
    BridgeError::transport("api", "ECOREUPDATE", message, 1)
}

fn parse_daemon_version_output(output: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(output).ok()?.trim();
    let version = text.strip_prefix("ordonnanzd ")?;
    (!version.is_empty() && semver::Version::parse(version).is_ok()).then(|| version.to_string())
}

fn read_binary_build(path: &Path) -> Option<CoreBuild> {
    let mut command = Command::new(path);
    ordonnanz_platform::windows::hide_console_window(&mut command);
    let output = command.arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let version = parse_daemon_version_output(&output.stdout)?;
    let bytes = std::fs::metadata(path).ok()?.len();
    Some(CoreBuild { version, bytes })
}

fn identity_differs(target: &CoreBuild, version: Option<&str>, bytes: Option<u64>) -> bool {
    if version != Some(target.version.as_str()) {
        return true;
    }
    bytes.is_some_and(|bytes| bytes > 0 && bytes != target.bytes)
}

fn running_build(status: &StatusResponse) -> (Option<String>, Option<u64>) {
    let version = (!status.version.is_empty()).then(|| status.version.clone());
    let bytes = (status.binary_bytes > 0).then_some(status.binary_bytes);
    (version, bytes)
}

fn build_status(
    app_version: &str,
    bundled: Option<CoreBuild>,
    running: Option<&StatusResponse>,
    installed_core_present: bool,
    installed: Option<CoreBuild>,
    running_managed: bool,
) -> CoreUpdateStatus {
    let core_running = running.is_some();
    let (running_version, running_bytes) = running.map_or((None, None), running_build);
    let installed_version = installed.as_ref().map(|build| build.version.clone());
    let installed_bytes = installed.as_ref().map(|build| build.bytes);
    let mut detail = None;
    let (running_core_stale, installed_core_stale, update_available, can_apply) = if let Some(
        target,
    ) =
        bundled.as_ref()
    {
        let running_stale =
            core_running && identity_differs(target, running_version.as_deref(), running_bytes);
        let installed_stale = installed_core_present
            && (installed.is_none()
                || identity_differs(target, installed_version.as_deref(), installed_bytes));
        let available = running_stale || installed_stale;
        let replace_ok = !core_running || running_managed;
        let can_apply = available && replace_ok;
        if available && !replace_ok {
            detail = Some(
                    "The running core is managed outside the app. Restart it with your service manager, then reopen Ordonnanz."
                        .to_string(),
                );
        }
        (running_stale, installed_stale, available, can_apply)
    } else {
        if core_running || installed_core_present {
            detail = Some(
                "The bundled core could not be inspected. Reinstall the app and try again."
                    .to_string(),
            );
        }
        (false, false, false, false)
    };
    CoreUpdateStatus {
        app_version: app_version.to_string(),
        bundled_version: bundled.as_ref().map(|build| build.version.clone()),
        bundled_bytes: bundled.as_ref().map(|build| build.bytes),
        running_version,
        running_bytes,
        core_running,
        running_core_stale,
        running_core_managed: core_running && running_managed,
        installed_core_present,
        installed_version,
        installed_bytes,
        installed_core_stale,
        update_available,
        can_apply,
        detail,
    }
}

fn running_status(bridge: &DesktopBridge) -> Result<Option<StatusResponse>, BridgeError> {
    match bridge.status() {
        Ok(status) => Ok(Some(status)),
        Err(error) if matches!(error.kind.as_str(), "unavailable" | "timeout") => Ok(None),
        Err(error) => Err(error),
    }
}

fn collect_status(
    bridge: &DesktopBridge,
    supervisor: &CoreSupervisor,
) -> Result<CoreUpdateStatus, BridgeError> {
    let bundled = supervisor.bundled_binary().and_then(read_binary_build);
    let running = running_status(bridge)?;
    let install_status = core_install::status();
    let installed_core_present = install_status.installed
        || install_status
            .binaries
            .iter()
            .any(|binary| binary.installed);
    let installed = if installed_core_present {
        install_status
            .binaries
            .iter()
            .find(|binary| binary.name == "ordonnanzd")
            .and_then(|binary| read_binary_build(Path::new(&binary.path)))
    } else {
        None
    };
    let running_managed = supervisor.can_replace_core();
    Ok(build_status(
        env!("CARGO_PKG_VERSION"),
        bundled,
        running.as_ref(),
        installed_core_present,
        installed,
        running_managed,
    ))
}

fn wait_for_idle(bridge: &DesktopBridge, timeout: Duration) -> Result<(), BridgeError> {
    let deadline = Instant::now() + timeout;
    loop {
        match bridge.status() {
            Ok(status) if status.state == "idle" => return Ok(()),
            Ok(status) if status.state == "error" => {
                let reason = status
                    .last_exit_reason
                    .filter(|reason| !reason.is_empty())
                    .map(|reason| format!(": {reason}"))
                    .unwrap_or_default();
                return Err(update_error(format!(
                    "The connection did not finish disconnecting safely{reason}. The core was left unchanged."
                )));
            }
            Ok(_) => {}
            Err(error) if matches!(error.kind.as_str(), "unavailable" | "timeout") => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Err(update_error(
                "The connection is still disconnecting. Wait for it to finish, then retry the core update.",
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn wait_for_reconnect(
    bridge: &DesktopBridge,
    timeout: Duration,
) -> Result<Option<String>, BridgeError> {
    let deadline = Instant::now() + timeout;
    loop {
        match bridge.status() {
            Ok(status) if status.state == "active" => return Ok(None),
            Ok(status) if status.state == "error" => {
                let reason = status
                    .last_exit_reason
                    .filter(|reason| !reason.is_empty())
                    .unwrap_or_else(|| "The connection attempt failed.".to_string());
                return Ok(Some(reason));
            }
            Ok(_) => {}
            Err(error) if matches!(error.kind.as_str(), "unavailable" | "timeout") => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Ok(Some(
                "The connection is still starting. Check Connection status.".to_string(),
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn new_transaction() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher
        .finalize()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

enum LiveCoreUpdate {
    Updated,
    Unavailable,
}

/// Try the daemon's live-update handoff before falling back to a disconnect and restart.
fn try_live_core_update(
    bridge: &DesktopBridge,
    target: &CoreBuild,
    installed_core_present: bool,
) -> Result<LiveCoreUpdate, BridgeError> {
    let transaction = new_transaction();
    match bridge.live_update("prepare", &transaction) {
        Ok(true) => {}
        Ok(false) => return Ok(LiveCoreUpdate::Unavailable),
        Err(error) if error.code == "EINVAL" => return Ok(LiveCoreUpdate::Unavailable),
        Err(_) => {
            let _ = bridge.live_update("abort", &transaction);
            return Ok(LiveCoreUpdate::Unavailable);
        }
    }
    if installed_core_present {
        if let Err(message) = core_install::install() {
            let _ = bridge.live_update("abort", &transaction);
            return Err(BridgeError::transport("api", "ECORE", message, 1));
        }
    }
    match bridge.live_update(&target.version, &transaction) {
        Ok(true) => Ok(LiveCoreUpdate::Updated),
        Ok(false) | Err(_) => {
            let _ = bridge.live_update("abort", &transaction);
            Ok(LiveCoreUpdate::Unavailable)
        }
    }
}

fn apply_update(
    bridge: &DesktopBridge,
    supervisor: &Arc<CoreSupervisor>,
) -> Result<CoreUpdateOutcome, BridgeError> {
    let _guard = APPLY_LOCK.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => update_error("A core update is already running."),
        TryLockError::Poisoned(_) => update_error("Core update state is unavailable."),
    })?;
    let target = supervisor
        .bundled_binary()
        .and_then(read_binary_build)
        .ok_or_else(|| {
            update_error(
                "The bundled core could not be inspected. Reinstall the app and try again.",
            )
        })?;
    let initial = running_status(bridge)?;
    let core_was_running = initial.is_some();
    let was_connected = initial
        .as_ref()
        .is_some_and(|status| matches!(status.state.as_str(), "active" | "starting"));
    let stopping = initial
        .as_ref()
        .is_some_and(|status| status.state == "stopping");
    let profile = initial
        .as_ref()
        .and_then(|status| {
            status
                .profile
                .clone()
                .or_else(|| status.last_profile.clone())
        })
        .filter(|profile| !profile.is_empty());
    if core_was_running && !supervisor.can_replace_core() {
        return Err(update_error(
            "The running core is managed outside the app. Restart it with your service manager, then reopen Ordonnanz.",
        ));
    }
    let install_status = core_install::status();
    let installed_core_present = install_status.installed
        || install_status
            .binaries
            .iter()
            .any(|binary| binary.installed);
    let installed = if installed_core_present {
        install_status
            .binaries
            .iter()
            .find(|binary| binary.name == "ordonnanzd")
            .and_then(|binary| read_binary_build(Path::new(&binary.path)))
    } else {
        None
    };
    let running_stale = initial.as_ref().is_some_and(|status| {
        let (version, bytes) = running_build(status);
        identity_differs(&target, version.as_deref(), bytes)
    });
    let installed_stale = installed_core_present
        && installed
            .as_ref()
            .is_none_or(|build| identity_differs(&target, Some(&build.version), Some(build.bytes)));
    if !running_stale && !installed_stale {
        return Ok(CoreUpdateOutcome {
            updated: false,
            live_updated: false,
            was_connected,
            reconnected: false,
            installed_core_updated: false,
            reconnect_error: None,
        });
    }
    if was_connected
        && initial
            .as_ref()
            .is_some_and(|status| status.state == "active")
        && matches!(
            try_live_core_update(bridge, &target, installed_core_present)?,
            LiveCoreUpdate::Updated
        )
    {
        let _ = supervisor.cleanup_orphaned_core_processes();
        return Ok(CoreUpdateOutcome {
            updated: true,
            live_updated: true,
            was_connected: true,
            reconnected: false,
            installed_core_updated: installed_core_present,
            reconnect_error: None,
        });
    }
    if was_connected {
        bridge.down(true).map_err(|error| {
            update_error(format!(
                "The connection could not be disconnected, so the core was left unchanged: {}",
                error.message
            ))
        })?;
        wait_for_idle(bridge, STOP_TIMEOUT)?;
    } else if stopping {
        wait_for_idle(bridge, STOP_TIMEOUT)?;
    }
    if core_was_running {
        supervisor
            .stop_managed_core_for_update()
            .map_err(update_error)?;
    }
    if installed_core_present {
        core_install::install()
            .map_err(|message| BridgeError::transport("api", "ECORE", message, 1))?;
    }
    if core_was_running {
        match supervisor.ensure() {
            CoreStart::Unavailable(message) => {
                return Err(update_error(format!(
                    "The updated core could not be started: {message}"
                )));
            }
            CoreStart::Attached { .. } | CoreStart::Spawned { .. } => {}
        }
        let restarted = bridge.status().map_err(|error| {
            update_error(format!(
                "The updated core did not answer after restart: {}",
                error.message
            ))
        })?;
        let (version, bytes) = running_build(&restarted);
        if identity_differs(&target, version.as_deref(), bytes) {
            return Err(update_error(
                "The restarted core does not match the bundled core. Reinstall the app and retry.",
            ));
        }
    }
    let mut reconnected = false;
    let mut reconnect_error = None;
    if was_connected {
        match bridge.up(profile) {
            Ok(_) => match wait_for_reconnect(bridge, STOP_TIMEOUT) {
                Ok(None) => reconnected = true,
                Ok(Some(reason)) => reconnect_error = Some(reason),
                Err(error) => reconnect_error = Some(error.message),
            },
            Err(error) => reconnect_error = Some(error.message),
        }
    }
    let _ = supervisor.cleanup_orphaned_core_processes();
    Ok(CoreUpdateOutcome {
        updated: true,
        live_updated: false,
        was_connected,
        reconnected,
        installed_core_updated: installed_core_present,
        reconnect_error,
    })
}

/// Report whether the running or per-user installed core differs from the bundled core.
///
/// # Errors
/// Returns an error when the running core cannot be queried for a reason other than being unavailable.
#[tauri::command]
pub async fn core_update_status(
    bridge: tauri::State<'_, DesktopBridge>,
    supervisor: tauri::State<'_, Arc<CoreSupervisor>>,
) -> Result<CoreUpdateStatus, BridgeError> {
    let bridge = bridge.inner().clone();
    let supervisor = supervisor.inner().clone();
    tauri::async_runtime::spawn_blocking(move || collect_status(&bridge, &supervisor))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Safely replace an outdated core, disconnecting and reconnecting only when connected.
///
/// # Errors
/// Returns an error when the connection cannot be disconnected, the old core cannot be stopped,
/// the per-user files cannot be installed, or the restarted core does not match the bundle.
#[tauri::command]
pub async fn core_update_apply(
    bridge: tauri::State<'_, DesktopBridge>,
    supervisor: tauri::State<'_, Arc<CoreSupervisor>>,
) -> Result<CoreUpdateOutcome, BridgeError> {
    let bridge = bridge.inner().clone();
    let supervisor = supervisor.inner().clone();
    tauri::async_runtime::spawn_blocking(move || apply_update(&bridge, &supervisor))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(version: &str, bytes: u64) -> CoreBuild {
        CoreBuild {
            version: version.to_string(),
            bytes,
        }
    }

    #[test]
    fn live_update_transactions_are_unique_32_hex_digits() {
        let first = new_transaction();
        let second = new_transaction();
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn version_and_size_both_detect_a_different_core() {
        let target = build("0.2.0", 4096);
        assert!(!identity_differs(&target, Some("0.2.0"), Some(4096)));
        assert!(identity_differs(&target, Some("0.1.0"), Some(4096)));
        assert!(identity_differs(&target, Some("0.2.0"), Some(4097)));
        assert!(identity_differs(&target, None, None));
        assert!(!identity_differs(&target, Some("0.2.0"), None));
        assert!(!identity_differs(&target, Some("0.2.0"), Some(0)));
    }

    #[test]
    fn parses_only_ordonnanzd_version_output() {
        assert_eq!(
            parse_daemon_version_output(b"ordonnanzd 0.2.0\n"),
            Some("0.2.0".to_string())
        );
        assert_eq!(parse_daemon_version_output(b"ordonnanzd\n"), None);
        assert_eq!(parse_daemon_version_output(b"0.2.0\n"), None);
        assert_eq!(
            parse_daemon_version_output(b"ordonnanzd not-semver\n"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn reads_bundled_or_installed_core_version_and_size() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory =
            std::env::temp_dir().join(format!("ordonnanz-core-build-{}-read", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let binary = directory.join("ordonnanzd");
        std::fs::write(&binary, "#!/bin/sh\nprintf 'ordonnanzd 1.4.0\\n'\n").unwrap();
        let mut permissions = std::fs::metadata(&binary).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&binary, permissions).unwrap();
        let parsed = read_binary_build(&binary).expect("core build");
        let bytes = std::fs::metadata(&binary).unwrap().len();
        let _ = std::fs::remove_dir_all(&directory);
        assert_eq!(parsed.version, "1.4.0");
        assert_eq!(parsed.bytes, bytes);
    }

    #[test]
    fn status_offers_update_for_outdated_running_core_only_when_replaceable() {
        let bundled = Some(build("0.2.0", 4096));
        let stale = StatusResponse {
            state: "idle".into(),
            version: "0.1.0".into(),
            binary_bytes: 3000,
            ..StatusResponse::default()
        };
        let managed = build_status("0.2.0", bundled.clone(), Some(&stale), false, None, true);
        assert!(managed.update_available);
        assert!(managed.running_core_stale);
        assert!(managed.can_apply);
        assert!(managed.running_core_managed);
        assert_eq!(managed.running_version.as_deref(), Some("0.1.0"));

        let external = build_status("0.2.0", bundled.clone(), Some(&stale), false, None, false);
        assert!(external.update_available);
        assert!(!external.can_apply);
        assert!(external.detail.unwrap().contains("service manager"));

        let same_size = StatusResponse {
            state: "idle".into(),
            version: "0.2.0".into(),
            binary_bytes: 4096,
            ..StatusResponse::default()
        };
        let current = build_status("0.2.0", bundled, Some(&same_size), false, None, true);
        assert!(!current.update_available);
        assert!(!current.can_apply);
    }

    #[test]
    fn status_detects_an_outdated_installed_core_and_missing_identity() {
        let bundled = Some(build("0.2.0", 4096));
        let installed = Some(build("0.2.0", 2048));
        let status = build_status("0.2.0", bundled.clone(), None, true, installed, false);
        assert!(status.installed_core_stale);
        assert!(status.update_available);
        assert!(status.can_apply);
        assert!(!status.core_running);

        let legacy_core = StatusResponse {
            state: "active".into(),
            profile: Some("work".into()),
            ..StatusResponse::default()
        };
        let status = build_status("0.2.0", bundled, Some(&legacy_core), false, None, true);
        assert!(status.running_core_stale);
        assert_eq!(status.running_version, None);
        assert_eq!(status.running_bytes, None);
    }

    #[test]
    fn missing_bundled_core_never_offers_an_update() {
        let installed = Some(build("0.1.0", 2048));
        let status = build_status("0.2.0", None, None, true, installed, false);
        assert!(!status.update_available);
        assert!(!status.can_apply);
        assert!(status.detail.unwrap().contains("bundled core"));
    }
}
