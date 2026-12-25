//! Native macOS surface snapshot and command queue (WidgetKit widget/controls).
//!
//! Invariants: only bounded, non-secret status fields and one validated command per file
//! cross the host <-> sandboxed WidgetKit extension boundary. Files are written atomically
//! with private permissions, malformed/oversized inputs are ignored/removed, and all daemon
//! errors are redacted before they reach the snapshot. The host must be running for live
//! status; after shutdown the snapshot is marked unavailable and never claims connected.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::{DaemonClient, SettingsDocument, StatusResponse};
use serde::{Deserialize, Serialize};

use crate::bridge::{BridgeError, DesktopBridge, control_socket_from_env};
use crate::core::CoreSupervisor;

/// Snapshot schema version shared with the WidgetKit extension.
pub(crate) const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
/// Command schema version shared with the WidgetKit extension.
pub(crate) const COMMAND_SCHEMA_VERSION: u32 = 1;
/// Maximum accepted snapshot serialized size.
pub(crate) const MAX_SNAPSHOT_BYTES: usize = 8 * 1024;
/// Maximum accepted command file size.
pub(crate) const MAX_COMMAND_BYTES: usize = 4 * 1024;
/// Maximum number of profile names carried in one snapshot.
pub(crate) const MAX_SNAPSHOT_PROFILES: usize = 12;
/// Maximum length of one profile name in a snapshot or command.
pub(crate) const MAX_PROFILE_NAME_CHARS: usize = 96;
/// Age after which the extension treats the snapshot as stale.
pub(crate) const STALE_AFTER_SECONDS: u64 = 45;
/// Maximum number of commands processed in one worker tick.
const MAX_COMMANDS_PER_TICK: usize = 8;
/// Worker tick interval.
const WORKER_TICK: Duration = Duration::from_millis(250);
/// Status polling interval.
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(1000);
/// Quiet sessions need only a periodic liveness signal.
const IDLE_HEARTBEAT: Duration = Duration::from_secs(5);
/// Settings polling interval for widget/control options.
const SETTINGS_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Fixed filename for an optional user-chosen widget background image.
pub(crate) const WIDGET_CUSTOM_ICON_FILE: &str = "widget-custom-icon.png";
/// Owner-only lock file used to elect the single snapshot/command worker process.
const WORKER_LOCK_FILE: &str = "worker.lock";
/// Retry interval while another surfaces worker owns the snapshot/command loop.
const WORKER_CLAIM_RETRY: Duration = Duration::from_millis(250);
/// Allowed widget background icon identifiers (app icon, macOS symbols, custom image).
pub(crate) const WIDGET_ICON_OPTIONS: &[&str] = &[
    "app", "shield", "lock", "globe", "network", "bolt", "moon", "custom",
];
/// Maximum accepted source image size for a custom widget background.
const MAX_WIDGET_ICON_SOURCE_BYTES: u64 = 12 * 1024 * 1024;
/// Maximum accepted resized PNG widget background size.
const MAX_WIDGET_ICON_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
/// Subdirectory inside the shared container.
const SHARED_SUBDIR: &[&str] = &[
    "Library",
    "Application Support",
    "org.ordonnanz.desktop",
    "native-surfaces",
];

static STOPPED: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);
static WORKER_OWNED: AtomicBool = AtomicBool::new(false);
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Exclusive single-writer lock held for the lifetime of the active worker loop.
struct WorkerLock {
    path: PathBuf,
}

impl Drop for WorkerLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn process_alive(pid: u32) -> bool {
    let pid = i32::try_from(pid).unwrap_or(0);
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks whether the process exists and is signalable;
    // it sends no signal and takes no pointers.
    let result = unsafe { libc::kill(pid, 0) };
    if result == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn try_claim_worker(dir: &Path) -> Option<WorkerLock> {
    let path = dir.join(WORKER_LOCK_FILE);
    for _ in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                let _ = file.sync_all();
                return Some(WorkerLock { path });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let owner_pid = fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| text.trim().parse::<u32>().ok());
                if owner_pid.is_some_and(process_alive) {
                    return None;
                }
                let _ = fs::remove_file(&path);
            }
            Err(_) => return None,
        }
    }
    None
}

fn default_true() -> bool {
    true
}

fn default_refresh_minutes() -> u64 {
    15
}

fn default_widget_icon() -> String {
    "app".to_string()
}

fn sanitize_widget_icon(raw: &str) -> String {
    if WIDGET_ICON_OPTIONS.contains(&raw) {
        raw.to_string()
    } else {
        "app".to_string()
    }
}

/// Validated widget/control preferences derived from daemon settings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SurfacePreferences {
    target_profile: Option<String>,
    allow_actions: bool,
    show_profile_name: bool,
    refresh_minutes: u64,
    widget_icon: String,
}

impl Default for SurfacePreferences {
    fn default() -> Self {
        Self {
            target_profile: None,
            allow_actions: true,
            show_profile_name: true,
            refresh_minutes: 15,
            widget_icon: default_widget_icon(),
        }
    }
}

impl SurfacePreferences {
    fn from_settings(settings: &SettingsDocument) -> Self {
        let surfaces = &settings.native_surfaces;
        Self {
            target_profile: sanitize_profile(&surfaces.target_profile),
            allow_actions: surfaces.allow_actions,
            show_profile_name: surfaces.show_profile_name,
            refresh_minutes: u64::from(surfaces.refresh_minutes.clamp(5, 60)),
            widget_icon: sanitize_widget_icon(&surfaces.widget_icon),
        }
    }
}

fn fetch_preferences(socket: &Path) -> SurfacePreferences {
    DaemonClient::new(socket.to_path_buf())
        .settings()
        .map(|response| SurfacePreferences::from_settings(&response.settings))
        .unwrap_or_else(|_| SurfacePreferences {
            allow_actions: false,
            show_profile_name: false,
            ..SurfacePreferences::default()
        })
}

/// Versioned status snapshot read by the sandboxed WidgetKit extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SurfaceSnapshot {
    /// Snapshot schema version.
    pub(crate) schema_version: u32,
    /// Unix seconds when this snapshot was written.
    pub(crate) updated_at: i64,
    /// Connection state: idle, starting, active, stopping, error or unavailable.
    pub(crate) state: String,
    /// Bounded non-secret active profile display name.
    pub(crate) profile: Option<String>,
    /// Daemon runtime generation.
    pub(crate) generation: u64,
    /// Stable redacted error code when state is error/unavailable.
    pub(crate) error_code: Option<String>,
    /// Bounded redacted error summary when state is error/unavailable.
    pub(crate) error_message: Option<String>,
    /// Whether the desktop host writer is running.
    pub(crate) host_running: bool,
    /// Age after which the extension must render stale/unavailable.
    pub(crate) stale_after_seconds: u64,
    /// Non-secret target profile for widget/control Connect actions.
    pub(crate) target_profile: Option<String>,
    /// Whether widget/control Connect and Disconnect actions are allowed.
    #[serde(default = "default_true")]
    pub(crate) allow_actions: bool,
    /// Whether the widget shows the active or target profile name.
    #[serde(default = "default_true")]
    pub(crate) show_profile_name: bool,
    /// Widget timeline refresh interval in minutes (5..=60).
    #[serde(default = "default_refresh_minutes")]
    pub(crate) refresh_minutes: u64,
    /// Widget background icon identifier.
    #[serde(default = "default_widget_icon")]
    pub(crate) widget_icon: String,
    /// Bytes uploaded in the current connection session.
    #[serde(default)]
    pub(crate) bytes_up: u64,
    /// Bytes downloaded in the current connection session.
    #[serde(default)]
    pub(crate) bytes_down: u64,
    /// Cumulative bytes uploaded across every connection session.
    #[serde(default)]
    pub(crate) lifetime_bytes_up: u64,
    /// Cumulative bytes downloaded across every connection session.
    #[serde(default)]
    pub(crate) lifetime_bytes_down: u64,
    /// Number of currently open proxy connections.
    #[serde(default)]
    pub(crate) active_connections: u64,
    /// Bounded non-secret names of valid profiles the widget can switch to.
    #[serde(default)]
    pub(crate) profiles: Vec<String>,
}

/// One validated command file written by the widget/control extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SurfaceCommand {
    /// Command schema version.
    schema_version: u32,
    /// connect, disconnect, toggle, switch_profile or select_profile.
    command: String,
    /// Bounded request identifier for traceability without secrets.
    request_id: String,
    /// Unix seconds when the extension created the request.
    created_at: i64,
    /// Optional explicit target profile for profile commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
}

impl SurfaceCommand {
    fn validate(self) -> Result<Self, String> {
        if self.schema_version != COMMAND_SCHEMA_VERSION {
            return Err("unsupported command schema version".to_string());
        }
        if !matches!(
            self.command.as_str(),
            "connect" | "disconnect" | "toggle" | "switch_profile" | "select_profile"
        ) {
            return Err("unsupported command".to_string());
        }
        if self.request_id.is_empty()
            || self.request_id.len() > 64
            || !self
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err("invalid request id".to_string());
        }
        if self.created_at <= 0 {
            return Err("invalid created_at".to_string());
        }
        if self.command == "select_profile" && self.profile.is_none() {
            return Err("select_profile requires a profile".to_string());
        }
        if let Some(profile) = self.profile.as_deref() {
            if !matches!(self.command.as_str(), "switch_profile" | "select_profile") {
                return Err("profile is only accepted for profile commands".to_string());
            }
            if profile.trim().is_empty()
                || profile.chars().count() > MAX_PROFILE_NAME_CHARS
                || profile.chars().any(char::is_control)
            {
                return Err("invalid profile target".to_string());
            }
        }
        Ok(self)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Resolve the shared data directory for an explicit home directory (tests).
pub(crate) fn shared_data_dir_for_home(home: &Path) -> PathBuf {
    let mut path = home
        .join("Library")
        .join("Containers")
        .join("org.ordonnanz.desktop.widgets")
        .join("Data");
    for part in SHARED_SUBDIR {
        path.push(part);
    }
    path
}

/// Resolve the shared data directory used by the host worker.
pub(crate) fn shared_data_dir() -> Option<PathBuf> {
    if let Some(override_dir) =
        std::env::var_os("ORDONNANZ_NATIVE_SURFACES_DIR").filter(|value| !value.is_empty())
    {
        return Some(PathBuf::from(override_dir));
    }
    if !cfg!(target_os = "macos") {
        return None;
    }
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|home| shared_data_dir_for_home(Path::new(&home)))
}

fn ensure_dirs(dir: &Path) -> io::Result<()> {
    for path in [dir.to_path_buf(), dir.join("commands")] {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp = path.with_extension(format!("tmp.{}.{}", std::process::id(), counter));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn sanitize_profile(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_PROFILE_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn sanitize_profiles(profiles: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for raw in profiles {
        let Some(profile) = sanitize_profile(raw) else {
            continue;
        };
        if result.iter().any(|existing| existing == &profile) {
            continue;
        }
        result.push(profile);
        if result.len() >= MAX_SNAPSHOT_PROFILES {
            break;
        }
    }
    result
}

// The small picker pages through a separate index so traffic writes stay <= 8 KiB.
const MAX_INDEX_BYTES: usize = 256 * 1024;
type ProfileIndex = BTreeMap<String, Vec<String>>;

fn profile_index(profiles: &[(String, String)]) -> ProfileIndex {
    let mut groups = ProfileIndex::new();
    let mut remaining = MAX_INDEX_BYTES - 2;
    for (name, group) in profiles.iter().take(2048) {
        if sanitize_profile(name).as_ref() != Some(name)
            || sanitize_profile(group).as_ref() != Some(group)
        {
            continue;
        }
        // Quoting can double each byte. Count the group on its first appearance.
        let cost = name.len() * 2
            + 3
            + if groups.contains_key(group) {
                0
            } else {
                group.len() * 2 + 6
            };
        if cost > remaining {
            break;
        }
        remaining -= cost;
        groups.entry(group.clone()).or_default().push(name.clone());
    }
    groups
}

fn fetch_profiles(socket: &Path, prefs: &SurfacePreferences) -> (Vec<String>, ProfileIndex) {
    let Ok(profiles) = DaemonClient::new(socket.to_path_buf()).profiles() else {
        return Default::default();
    };
    let valid: Vec<_> = profiles
        .into_iter()
        .filter(|p| p.valid)
        .map(|p| (p.name, p.group))
        .collect();
    let groups = if prefs.allow_actions && prefs.show_profile_name {
        profile_index(&valid)
    } else {
        ProfileIndex::new()
    };
    let names = valid.into_iter().map(|(name, _)| name).collect::<Vec<_>>();
    (sanitize_profiles(&names), groups)
}

fn publish_index(dir: &Path, groups: &ProfileIndex) -> io::Result<()> {
    let data = serde_json::to_vec(groups)?;
    if data.len() > MAX_INDEX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    atomic_write_private(&dir.join("profile-groups.json"), &data)
}

fn sanitize_error(raw: &str) -> String {
    let redacted = ordonnanz_observe::redaction::redact(raw);
    redacted
        .chars()
        .filter(|character| !character.is_control())
        .take(180)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_code(raw: &str) -> String {
    raw.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .take(32)
        .collect::<String>()
        .to_ascii_uppercase()
}

fn snapshot_from_status(
    status: &StatusResponse,
    updated_at: i64,
    preferences: &SurfacePreferences,
    profiles: &[String],
) -> SurfaceSnapshot {
    let state = match status.state.as_str() {
        "idle" | "starting" | "active" | "stopping" | "error" => status.state.clone(),
        _ => "unavailable".to_string(),
    };
    let (error_code, error_message) = if state == "error" {
        let message = status
            .last_exit_reason
            .as_deref()
            .or(Some("connection stopped with an error"))
            .map(sanitize_error)
            .filter(|message| !message.is_empty());
        (Some("EDAEMON".to_string()), message)
    } else if state == "unavailable" {
        (Some("EUNKNOWN".to_string()), None)
    } else {
        (None, None)
    };
    let profile = status
        .profile
        .as_deref()
        .and_then(sanitize_profile)
        .or_else(|| {
            if matches!(state.as_str(), "idle" | "unavailable") {
                None
            } else {
                status.last_profile.as_deref().and_then(sanitize_profile)
            }
        });
    let target_profile = preferences.target_profile.clone().or_else(|| {
        profile
            .clone()
            .or_else(|| status.last_profile.as_deref().and_then(sanitize_profile))
    });
    SurfaceSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        updated_at,
        state,
        profile,
        generation: status.generation,
        error_code,
        error_message,
        host_running: true,
        stale_after_seconds: STALE_AFTER_SECONDS,
        target_profile,
        allow_actions: preferences.allow_actions,
        show_profile_name: preferences.show_profile_name,
        refresh_minutes: preferences.refresh_minutes,
        widget_icon: preferences.widget_icon.clone(),
        bytes_up: status.bytes_up,
        bytes_down: status.bytes_down,
        lifetime_bytes_up: status.lifetime_bytes_up,
        lifetime_bytes_down: status.lifetime_bytes_down,
        active_connections: status.active_connections,
        profiles: sanitize_profiles(profiles),
    }
}

fn snapshot_from_error(
    error: &BridgeError,
    updated_at: i64,
    preferences: &SurfacePreferences,
    profiles: &[String],
) -> SurfaceSnapshot {
    SurfaceSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        updated_at,
        state: "unavailable".to_string(),
        profile: None,
        generation: 0,
        error_code: Some(sanitize_code(&error.code)),
        error_message: Some(sanitize_error(&error.message)),
        host_running: true,
        stale_after_seconds: STALE_AFTER_SECONDS,
        target_profile: preferences.target_profile.clone(),
        allow_actions: preferences.allow_actions,
        show_profile_name: preferences.show_profile_name,
        refresh_minutes: preferences.refresh_minutes,
        widget_icon: preferences.widget_icon.clone(),
        bytes_up: 0,
        bytes_down: 0,
        lifetime_bytes_up: 0,
        lifetime_bytes_down: 0,
        active_connections: 0,
        profiles: sanitize_profiles(profiles),
    }
}

fn snapshot_from_command_error(
    error: &BridgeError,
    updated_at: i64,
    preferences: &SurfacePreferences,
    profiles: &[String],
) -> SurfaceSnapshot {
    SurfaceSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        updated_at,
        state: "error".to_string(),
        profile: None,
        generation: 0,
        error_code: Some(sanitize_code(&error.code)),
        error_message: Some(sanitize_error(&error.message)),
        host_running: true,
        stale_after_seconds: STALE_AFTER_SECONDS,
        target_profile: preferences.target_profile.clone(),
        allow_actions: preferences.allow_actions,
        show_profile_name: preferences.show_profile_name,
        refresh_minutes: preferences.refresh_minutes,
        widget_icon: preferences.widget_icon.clone(),
        bytes_up: 0,
        bytes_down: 0,
        lifetime_bytes_up: 0,
        lifetime_bytes_down: 0,
        active_connections: 0,
        profiles: sanitize_profiles(profiles),
    }
}

fn unavailable_snapshot(updated_at: i64) -> SurfaceSnapshot {
    SurfaceSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        updated_at,
        state: "unavailable".to_string(),
        profile: None,
        generation: 0,
        error_code: Some("EHOSTSTOPPED".to_string()),
        error_message: Some("Open ordonnanz to refresh connection status".to_string()),
        host_running: false,
        stale_after_seconds: STALE_AFTER_SECONDS,
        target_profile: None,
        allow_actions: false,
        show_profile_name: true,
        refresh_minutes: 15,
        widget_icon: default_widget_icon(),
        bytes_up: 0,
        bytes_down: 0,
        lifetime_bytes_up: 0,
        lifetime_bytes_down: 0,
        active_connections: 0,
        profiles: Vec::new(),
    }
}

fn write_snapshot(dir: &Path, snapshot: &SurfaceSnapshot) -> Result<(), String> {
    let bytes = serde_json::to_vec(snapshot).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err("snapshot exceeds size bound".to_string());
    }
    ensure_dirs(dir).map_err(|error| error.to_string())?;
    atomic_write_private(&dir.join("status.json"), &bytes).map_err(|error| error.to_string())
}

fn parse_command(bytes: &[u8]) -> Result<SurfaceCommand, String> {
    if bytes.is_empty() || bytes.len() > MAX_COMMAND_BYTES {
        return Err("command file is empty or oversized".to_string());
    }
    let command: SurfaceCommand =
        serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    command.validate()
}

#[cfg(test)]
fn validate_snapshot_json(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err("snapshot is empty or oversized".to_string());
    }
    let snapshot: SurfaceSnapshot =
        serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err("unsupported snapshot schema version".to_string());
    }
    if snapshot.stale_after_seconds == 0 || snapshot.stale_after_seconds > 3600 {
        return Err("invalid stale_after_seconds".to_string());
    }
    if snapshot.state.len() > 32
        || snapshot
            .profile
            .as_deref()
            .is_some_and(|p| p.chars().count() > MAX_PROFILE_NAME_CHARS)
        || snapshot
            .target_profile
            .as_deref()
            .is_some_and(|p| p.chars().count() > MAX_PROFILE_NAME_CHARS)
    {
        return Err("snapshot field exceeds bound".to_string());
    }
    if snapshot.profiles.len() > MAX_SNAPSHOT_PROFILES
        || snapshot.profiles.iter().any(|profile| {
            profile.trim().is_empty()
                || profile.chars().count() > MAX_PROFILE_NAME_CHARS
                || profile.chars().any(char::is_control)
        })
    {
        return Err("snapshot profiles exceed bound".to_string());
    }
    if !(5..=60).contains(&snapshot.refresh_minutes) {
        return Err("refresh_minutes is out of range".to_string());
    }
    if snapshot.error_code.as_deref().is_some_and(|c| c.len() > 32)
        || snapshot
            .error_message
            .as_deref()
            .is_some_and(|m| m.len() > 180)
    {
        return Err("snapshot error field exceeds bound".to_string());
    }
    if !WIDGET_ICON_OPTIONS.contains(&snapshot.widget_icon.as_str()) {
        return Err("snapshot widget_icon is unsupported".to_string());
    }
    Ok(())
}

fn read_limited_file(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() || metadata.nlink() != 1 {
        return Err("not a regular single-link file".to_string());
    }
    let file = fs::File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > limit {
        return Err("file exceeds size bound".to_string());
    }
    Ok(bytes)
}

/// Convert and store a user-chosen image for the widget background only.
///
/// # Errors
///
/// Returns a path-free error when the source is not a supported image or cannot be stored.
pub(crate) fn import_custom_widget_icon(source: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source)
        .map_err(|_| "the selected image file was not found".to_string())?;
    if !metadata.file_type().is_file() || metadata.nlink() != 1 {
        return Err("choose a regular image file".to_string());
    }
    if metadata.len() == 0 || metadata.len() > MAX_WIDGET_ICON_SOURCE_BYTES {
        return Err("choose an image smaller than 12 MiB".to_string());
    }
    let extension = source
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !matches!(
        extension.as_str(),
        "png" | "jpg" | "jpeg" | "heic" | "heif" | "tif" | "tiff"
    ) {
        return Err("choose a PNG, JPEG, HEIC or TIFF image".to_string());
    }
    let directory =
        shared_data_dir().ok_or_else(|| "native surfaces are unavailable".to_string())?;
    ensure_dirs(&directory).map_err(|error| error.to_string())?;
    let temporary = directory.join(format!(
        ".widget-custom-icon-{}.tmp.png",
        std::process::id()
    ));
    let _ = fs::remove_file(&temporary);
    let conversion = Command::new("/usr/bin/sips")
        .args(["-Z", "512", "-s", "format", "png"])
        .arg(source)
        .arg("--out")
        .arg(&temporary)
        .output();
    match conversion {
        Ok(output) if output.status.success() => {}
        _ => {
            let _ = fs::remove_file(&temporary);
            return Err(
                "cannot import the selected image. Choose a PNG, JPEG, HEIC or TIFF image."
                    .to_string(),
            );
        }
    }
    let converted = fs::metadata(&temporary).map_err(|_| {
        let _ = fs::remove_file(&temporary);
        "cannot read the converted widget image".to_string()
    })?;
    if !converted.file_type().is_file()
        || converted.len() == 0
        || converted.len() > MAX_WIDGET_ICON_OUTPUT_BYTES
    {
        let _ = fs::remove_file(&temporary);
        return Err("the selected image could not be resized for the widget".to_string());
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .map_err(|error| error.to_string())?;
    fs::rename(&temporary, directory.join(WIDGET_CUSTOM_ICON_FILE)).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        error.to_string()
    })?;
    request_reload();
    Ok(())
}

fn valid_profiles(bridge: &DesktopBridge) -> Result<Vec<String>, BridgeError> {
    Ok(sanitize_profiles(
        &bridge
            .profiles()?
            .into_iter()
            .filter(|profile| profile.valid)
            .map(|profile| profile.name)
            .collect::<Vec<_>>(),
    ))
}

fn connect_target(
    bridge: &DesktopBridge,
    preferences: &SurfacePreferences,
) -> Result<(), BridgeError> {
    let fresh_target = bridge
        .settings()
        .ok()
        .map(|response| SurfacePreferences::from_settings(&response.settings))
        .and_then(|fresh| fresh.target_profile);
    let target = fresh_target.or_else(|| preferences.target_profile.clone());
    let status = bridge.status()?;
    let active = matches!(status.state.as_str(), "active" | "starting");
    if let Some(target) = target {
        if active {
            if status.profile.as_deref() == Some(target.as_str()) {
                return Ok(());
            }
            bridge.down(true)?;
            return bridge.up(Some(target)).map(|_| ());
        }
        return bridge.up(Some(target)).map(|_| ());
    }
    if active {
        return Ok(());
    }
    let profile = status.profile.or(status.last_profile);
    bridge.up(profile).map(|_| ())
}

fn switch_profile(bridge: &DesktopBridge, requested: Option<&str>) -> Result<(), BridgeError> {
    let valid = valid_profiles(bridge)?;
    if valid.is_empty() {
        return Err(BridgeError::invalid("no valid profiles to switch to"));
    }
    let status = bridge.status()?;
    let current = status
        .profile
        .as_deref()
        .and_then(sanitize_profile)
        .or_else(|| status.last_profile.as_deref().and_then(sanitize_profile));
    let target = if let Some(requested) = requested {
        let requested = sanitize_profile(requested)
            .ok_or_else(|| BridgeError::invalid("invalid profile target"))?;
        if !valid.iter().any(|profile| profile == &requested) {
            return Err(BridgeError::invalid("profile is not available"));
        }
        requested
    } else {
        let next_index = current
            .as_deref()
            .and_then(|current| valid.iter().position(|profile| profile == current))
            .map(|index| (index + 1) % valid.len())
            .unwrap_or(0);
        valid[next_index].clone()
    };
    let active = matches!(status.state.as_str(), "active" | "starting" | "stopping");
    if active && status.profile.as_deref() == Some(target.as_str()) {
        return Ok(());
    }
    if active {
        bridge.down(true)?;
    }
    bridge.up(Some(target)).map(|_| ())
}

fn select_profile(bridge: &DesktopBridge, requested: Option<&str>) -> Result<(), BridgeError> {
    let requested = requested
        .and_then(sanitize_profile)
        .ok_or_else(|| BridgeError::invalid("invalid profile target"))?;
    if !bridge
        .profiles()?
        .iter()
        .any(|p| p.valid && p.name == requested)
    {
        return Err(BridgeError::invalid("profile is not available"));
    }
    let mut settings = bridge.settings()?.settings;
    if !settings.native_surfaces.allow_actions || !settings.native_surfaces.show_profile_name {
        return Err(BridgeError::invalid("widget profile selection is disabled"));
    }
    if sanitize_profile(&settings.native_surfaces.target_profile).as_deref()
        != Some(requested.as_str())
    {
        settings.native_surfaces.target_profile = requested.clone();
        bridge.update_settings(settings)?;
    }
    let status = bridge.status()?;
    let active = matches!(status.state.as_str(), "active" | "starting" | "stopping");
    if active && status.profile.as_deref() != Some(requested.as_str()) {
        bridge.down(true)?;
        bridge.up(Some(requested)).map(|_| ())
    } else {
        Ok(())
    }
}

fn execute_command(
    bridge: &DesktopBridge,
    command: &SurfaceCommand,
    preferences: &SurfacePreferences,
) -> Result<(), BridgeError> {
    match command.command.as_str() {
        "connect" => connect_target(bridge, preferences),
        "disconnect" => {
            let status = bridge.status()?;
            if matches!(status.state.as_str(), "active" | "starting" | "stopping") {
                bridge.down(true).map(|_| ())
            } else {
                Ok(())
            }
        }
        "toggle" => {
            let status = bridge.status()?;
            if matches!(status.state.as_str(), "active" | "starting" | "stopping") {
                bridge.down(true).map(|_| ())
            } else {
                connect_target(bridge, preferences)
            }
        }
        "switch_profile" => switch_profile(bridge, command.profile.as_deref()),
        "select_profile" => select_profile(bridge, command.profile.as_deref()),
        _ => Ok(()),
    }
}

fn clear_pending_connection(dir: &Path) {
    let _ = fs::remove_file(dir.join("pending.json"));
}

/// Process up to MAX_COMMANDS_PER_TICK queued command files. Returns true when any command
/// file was attempted so the snapshot/reload should refresh.
fn process_commands(
    bridge: &DesktopBridge,
    dir: &Path,
    preferences: &SurfacePreferences,
    profiles: &[String],
) -> bool {
    let commands_dir = dir.join("commands");
    let Ok(entries) = fs::read_dir(&commands_dir) else {
        return false;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
        .collect();
    files.sort();
    files.truncate(MAX_COMMANDS_PER_TICK);
    let mut attempted = false;
    for path in files {
        attempted = true;
        let parsed =
            read_limited_file(&path, MAX_COMMAND_BYTES).and_then(|bytes| parse_command(&bytes));
        let _ = fs::remove_file(&path);
        if let Ok(command) = parsed {
            if !preferences.allow_actions {
                continue;
            }
            if let Err(error) = execute_command(bridge, &command, preferences) {
                let snapshot =
                    snapshot_from_command_error(&error, unix_now(), preferences, profiles);
                if let Err(error) = write_snapshot(dir, &snapshot) {
                    eprintln!("ordonnanz-desktop: native surface snapshot write failed: {error}");
                }
                clear_pending_connection(dir);
                request_reload();
            }
        }
    }
    attempted
}

fn publish_sample(snapshot: &SurfaceSnapshot, since_write: Duration) -> bool {
    // Called on each one-second status poll. Traffic does not spend a WidgetKit reload.
    snapshot.state == "active" || since_write >= IDLE_HEARTBEAT
}

fn semantic_changed(previous: Option<&SurfaceSnapshot>, next: &SurfaceSnapshot) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    previous.state != next.state
        || previous.profiles != next.profiles
        || previous.profile != next.profile
        || previous.target_profile != next.target_profile
        || previous.allow_actions != next.allow_actions
        || previous.show_profile_name != next.show_profile_name
        || previous.refresh_minutes != next.refresh_minutes
        || previous.widget_icon != next.widget_icon
        || previous.generation != next.generation
        || previous.error_code != next.error_code
        || previous.error_message != next.error_message
        || previous.host_running != next.host_running
        || previous.schema_version != next.schema_version
}

/// Request WidgetKit/ControlCenter timeline and control reloads from the host app.
pub(crate) fn request_reload() {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: SurfaceBridge.swift exports this no-argument C ABI function; it is linked
        // into ordonnanz-desktop on macOS and only calls safe WidgetKit reload APIs.
        unsafe {
            ordonnanz_surfaces_reload();
        }
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn ordonnanz_surfaces_reload();
}

fn worker_loop(bridge: DesktopBridge, dir: PathBuf, core: Option<CoreSupervisor>) {
    let lock = loop {
        if STOPPED.load(Ordering::SeqCst) {
            return;
        }
        if let Some(lock) = try_claim_worker(&dir) {
            break lock;
        }
        thread::sleep(WORKER_CLAIM_RETRY);
    };
    WORKER_OWNED.store(true, Ordering::SeqCst);
    let socket = control_socket_from_env();
    let mut preferences = SurfacePreferences::default();
    let mut profiles: Vec<String> = Vec::new();
    let mut groups = ProfileIndex::new();
    let mut published_groups = None;
    let mut last_settings_poll = Instant::now() - SETTINGS_POLL_INTERVAL;
    let mut last_snapshot: Option<SurfaceSnapshot> = None;
    let mut last_poll = Instant::now() - STATUS_POLL_INTERVAL;
    let mut last_heartbeat = Instant::now() - IDLE_HEARTBEAT;
    let mut last_core_ensure = Instant::now() - Duration::from_secs(60);
    if let Some(supervisor) = core.as_ref() {
        let _ = supervisor.ensure();
        last_core_ensure = Instant::now();
    }
    while !STOPPED.load(Ordering::SeqCst) {
        if last_settings_poll.elapsed() >= SETTINGS_POLL_INTERVAL {
            preferences = fetch_preferences(&socket);
            (profiles, groups) = fetch_profiles(&socket, &preferences);
            last_settings_poll = Instant::now();
        }
        let command_attempted = process_commands(&bridge, &dir, &preferences, &profiles);
        if command_attempted || last_poll.elapsed() >= STATUS_POLL_INTERVAL {
            last_poll = Instant::now();
            if command_attempted {
                preferences = fetch_preferences(&socket);
                (profiles, groups) = fetch_profiles(&socket, &preferences);
                last_settings_poll = Instant::now();
            }
            let status = bridge.status();
            let now = unix_now();
            if status.is_err() {
                if let Some(supervisor) = core.as_ref() {
                    if last_core_ensure.elapsed() >= Duration::from_secs(5) {
                        let _ = supervisor.ensure();
                        last_core_ensure = Instant::now();
                    }
                }
            }
            let snapshot = match status {
                Ok(status) => snapshot_from_status(&status, now, &preferences, &profiles),
                Err(error) => snapshot_from_error(&error, now, &preferences, &profiles),
            };
            if STOPPED.load(Ordering::SeqCst) {
                break;
            }
            let index_changed = published_groups.as_ref() != Some(&groups);
            let index_written = index_changed && publish_index(&dir, &groups).is_ok();
            if index_changed && !index_written {
                let _ = fs::remove_file(dir.join("profile-groups.json"));
                published_groups = None;
            }
            let changed = index_written || semantic_changed(last_snapshot.as_ref(), &snapshot);
            if changed || command_attempted || publish_sample(&snapshot, last_heartbeat.elapsed()) {
                match write_snapshot(&dir, &snapshot) {
                    Ok(()) => {
                        if index_written {
                            published_groups = Some(groups.clone());
                        }
                        last_heartbeat = Instant::now();
                        if command_attempted {
                            clear_pending_connection(&dir);
                        }
                        if changed || command_attempted {
                            request_reload();
                        }
                        last_snapshot = Some(snapshot);
                    }
                    Err(error) => {
                        eprintln!(
                            "ordonnanz-desktop: native surface snapshot write failed: {error}"
                        );
                    }
                }
            }
        }
        let remaining = STATUS_POLL_INTERVAL.saturating_sub(last_poll.elapsed());
        thread::sleep(remaining.min(WORKER_TICK));
    }
    drop(lock);
}

/// Run the snapshot/command worker as a headless macOS background agent.
///
/// The worker waits for the single-writer ownership socket, supervises the daemon core,
/// and keeps refreshing the surface snapshot and executing queued App Intent commands even
/// when the desktop GUI host is closed.
pub(crate) fn run_headless_agent() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let dir = shared_data_dir()
            .ok_or_else(|| "native surfaces data directory is unavailable".to_string())?;
        ensure_dirs(&dir).map_err(|error| error.to_string())?;
        let bridge = DesktopBridge::from_env();
        let supervisor = CoreSupervisor::from_env();
        worker_loop(bridge, dir, Some(supervisor));
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("the native surfaces agent is available on macOS only".to_string())
    }
}

/// Start the background snapshot/command worker once for this process.
pub(crate) fn start(bridge: DesktopBridge) {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    STOPPED.store(false, Ordering::SeqCst);
    WORKER_OWNED.store(false, Ordering::SeqCst);
    let Some(dir) = shared_data_dir() else {
        STARTED.store(false, Ordering::SeqCst);
        return;
    };
    if let Err(error) = ensure_dirs(&dir) {
        eprintln!("ordonnanz-desktop: native surfaces unavailable: {error}");
        STARTED.store(false, Ordering::SeqCst);
        return;
    }
    let worker_dir = dir.clone();
    if let Err(error) = thread::Builder::new()
        .name("ordonnanz-native-surfaces".to_string())
        .spawn(move || worker_loop(bridge, worker_dir, None))
    {
        eprintln!("ordonnanz-desktop: native surfaces worker failed: {error}");
        STARTED.store(false, Ordering::SeqCst);
    }
}

/// Stop updating the snapshot and mark surfaces unavailable so widgets/controls never show
/// a stale connected state after the host exits. When the headless agent owns the worker
/// this host leaves the snapshot intact for the new owner.
pub(crate) fn shutdown() {
    STOPPED.store(true, Ordering::SeqCst);
    if !WORKER_OWNED.load(Ordering::SeqCst) {
        return;
    }
    if let Some(dir) = shared_data_dir() {
        if ensure_dirs(&dir).is_ok() {
            let snapshot = unavailable_snapshot(unix_now());
            if let Err(error) = write_snapshot(&dir, &snapshot) {
                eprintln!("ordonnanz-desktop: native surface shutdown snapshot failed: {error}");
            }
            clear_pending_connection(&dir);
            request_reload();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-native-surfaces-{}-{id}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("temp dir");
        directory
    }

    fn sample_status(state: &str, profile: Option<&str>) -> StatusResponse {
        StatusResponse {
            state: state.to_string(),
            startup_stage: None,
            reconnect_pending: None,
            profile_switch_guard: None,
            profile: profile.map(str::to_string),
            since: Some(1_790_000_000),
            bytes_up: 0,
            bytes_down: 0,
            session_bytes_by_decision: None,
            lifetime_bytes_up: 0,
            lifetime_bytes_down: 0,
            resolver: Some("captured-local".to_string()),
            startup_dns_warning: None,
            last_exit_reason: None,
            last_profile: profile.map(str::to_string),
            generation: 3,
            active_connections: 0,
            tls_negotiations: Vec::new(),
            post_quantum: None,
            version: String::new(),
            binary_bytes: 0,
            recovery: None,
        }
    }

    #[test]
    fn fixture_matches_the_snapshot_contract_and_has_no_secret_fields() {
        let fixture = include_str!("../../../tests/fixtures/desktop/native-surface-status.json");
        assert!(fixture.len() <= MAX_SNAPSHOT_BYTES);
        validate_snapshot_json(fixture.as_bytes()).expect("fixture is valid");
        let value: serde_json::Value = serde_json::from_str(fixture).expect("fixture json");
        let object = value.as_object().expect("snapshot object");
        let allowed = [
            "schema_version",
            "updated_at",
            "state",
            "profile",
            "generation",
            "error_code",
            "error_message",
            "host_running",
            "stale_after_seconds",
            "target_profile",
            "allow_actions",
            "show_profile_name",
            "refresh_minutes",
            "widget_icon",
            "bytes_up",
            "bytes_down",
            "lifetime_bytes_up",
            "lifetime_bytes_down",
            "active_connections",
            "profiles",
        ];
        for key in object.keys() {
            assert!(allowed.contains(&key.as_str()), "unexpected key {key}");
        }
        for forbidden in ["uuid", "password", "key", "secret", "token", "subscription"] {
            assert!(!fixture.to_lowercase().contains(forbidden));
        }
    }

    #[test]
    fn preferences_follow_settings_and_bound_refresh_interval() {
        let mut settings = SettingsDocument::default();
        settings.native_surfaces.target_profile = " work ".to_string();
        settings.native_surfaces.allow_actions = false;
        settings.native_surfaces.show_profile_name = false;
        settings.native_surfaces.refresh_minutes = 120;
        settings.native_surfaces.widget_icon = "globe".to_string();
        let preferences = SurfacePreferences::from_settings(&settings);
        assert_eq!(preferences.target_profile.as_deref(), Some("work"));
        assert!(!preferences.allow_actions);
        assert!(!preferences.show_profile_name);
        assert_eq!(preferences.refresh_minutes, 60);
        assert_eq!(preferences.widget_icon, "globe");

        let snapshot = snapshot_from_status(&sample_status("idle", None), 42, &preferences, &[]);
        assert_eq!(snapshot.target_profile.as_deref(), Some("work"));
        assert!(!snapshot.allow_actions);
        assert!(!snapshot.show_profile_name);
        assert_eq!(snapshot.refresh_minutes, 60);
        assert_eq!(snapshot.widget_icon, "globe");

        settings.native_surfaces.widget_icon = "not-an-icon".to_string();
        let fallback = SurfacePreferences::from_settings(&settings);
        assert_eq!(fallback.widget_icon, "app");
    }

    #[test]
    fn custom_widget_icon_import_rejects_missing_and_invalid_sources() {
        assert!(import_custom_widget_icon(Path::new("/nonexistent/widget-image.png")).is_err());
        let directory = temp_dir("custom-icon");
        let bad = directory.join("bad.txt");
        fs::write(&bad, b"not an image").expect("bad fixture");
        assert!(import_custom_widget_icon(&bad).is_err());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn picker_groups_include_later_profiles_without_exposing_ambiguous_names() {
        let mut rows: Vec<_> = (0..15).map(|i| (format!("p{i}"), "local".into())).collect();
        rows.push(("work".into(), "remote".into()));
        rows.push(("work\n".into(), "bad".into()));
        let groups = profile_index(&rows);
        assert_eq!(groups["remote"], ["work"]);
        assert_eq!(groups["local"].len(), 15);
        assert!(!groups.contains_key("bad"));
        let many = vec![("界".repeat(96), "test".into()); 2048];
        assert!(serde_json::to_vec(&profile_index(&many)).unwrap().len() <= MAX_INDEX_BYTES);
    }

    #[test]
    fn active_traffic_is_published_every_second_without_reloading_the_timeline() {
        assert_eq!(STATUS_POLL_INTERVAL, Duration::from_secs(1));
        let prefs = SurfacePreferences::default();
        let mut status = sample_status("active", Some("work"));
        let start = snapshot_from_status(&status, 10, &prefs, &[]);
        status.bytes_up += 8;
        status.bytes_down += 16;
        status.active_connections += 1;
        let next = snapshot_from_status(&status, 11, &prefs, &[]);
        assert!(publish_sample(&next, STATUS_POLL_INTERVAL));
        assert!(!semantic_changed(Some(&start), &next));
        let idle = snapshot_from_status(&sample_status("idle", None), 12, &prefs, &[]);
        assert!(semantic_changed(Some(&next), &idle));
        assert!(!publish_sample(&idle, STATUS_POLL_INTERVAL));
        assert!(publish_sample(&idle, IDLE_HEARTBEAT));
    }

    #[test]
    fn snapshot_mapping_is_bounded_redacted_and_truthful() {
        let preferences = SurfacePreferences::default();
        let mut active_status = sample_status("active", Some("work"));
        active_status.bytes_up = 1_200;
        active_status.bytes_down = 8_400;
        active_status.lifetime_bytes_up = 12_345;
        active_status.lifetime_bytes_down = 67_890;
        active_status.active_connections = 4;
        let profiles = vec![
            "work".to_string(),
            " work ".to_string(),
            "home\u{0007}".to_string(),
            "x".repeat(200),
        ];
        let active = snapshot_from_status(&active_status, 42, &preferences, &profiles);
        assert_eq!(active.state, "active");
        assert_eq!(active.profile.as_deref(), Some("work"));
        assert_eq!(active.target_profile.as_deref(), Some("work"));
        assert!(active.allow_actions);
        assert!(active.show_profile_name);
        assert_eq!(active.refresh_minutes, 15);
        assert!(active.error_code.is_none());
        assert!(active.host_running);
        assert_eq!(active.bytes_up, 1_200);
        assert_eq!(active.bytes_down, 8_400);
        assert_eq!(active.lifetime_bytes_up, 12_345);
        assert_eq!(active.lifetime_bytes_down, 67_890);
        assert_eq!(active.active_connections, 4);
        assert_eq!(active.profiles.len(), 3);
        assert_eq!(active.profiles[0], "work");
        assert_eq!(active.profiles[1], "home");
        assert_eq!(active.profiles[2].chars().count(), MAX_PROFILE_NAME_CHARS);

        let many_profiles: Vec<String> = (0..30).map(|index| format!("profile-{index}")).collect();
        let bounded = sanitize_profiles(&many_profiles);
        assert_eq!(bounded.len(), MAX_SNAPSHOT_PROFILES);

        let mut failed = sample_status("error", Some("work\u{0007}"));
        failed.last_exit_reason = Some("failed with secret password=hunter2".to_string());
        let snapshot = snapshot_from_status(&failed, 42, &preferences, &[]);
        assert_eq!(snapshot.state, "error");
        assert_eq!(snapshot.profile.as_deref(), Some("work"));
        assert!(
            !snapshot
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("hunter2")
        );
        assert!(snapshot.error_message.as_deref().unwrap_or("").len() <= 180);

        let long_profile = "x".repeat(500);
        let snapshot = snapshot_from_status(
            &sample_status("active", Some(&long_profile)),
            42,
            &preferences,
            &[],
        );
        assert_eq!(snapshot.profile.as_ref().map(String::len), Some(96));

        let bridge_error = BridgeError {
            code: "EUNAVAILABLE".to_string(),
            message: "daemon unavailable".to_string(),
            hint: None,
            exit: 69,
            kind: "unavailable".to_string(),
        };
        let unavailable = snapshot_from_error(&bridge_error, 42, &preferences, &[]);
        assert_eq!(unavailable.state, "unavailable");
        assert_eq!(unavailable.error_code.as_deref(), Some("EUNAVAILABLE"));
        assert!(unavailable.host_running);

        let stopped = unavailable_snapshot(42);
        assert!(!stopped.host_running);
        assert_eq!(stopped.state, "unavailable");
    }

    #[test]
    fn snapshot_write_is_private_and_validates_bounds() {
        let directory = temp_dir("write");
        let snapshot = snapshot_from_status(
            &sample_status("active", Some("work")),
            42,
            &SurfacePreferences::default(),
            &["work".to_string(), "home".to_string()],
        );
        write_snapshot(&directory, &snapshot).expect("write snapshot");
        let path = directory.join("status.json");
        let metadata = fs::metadata(&path).expect("snapshot metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let bytes = fs::read(&path).expect("read snapshot");
        validate_snapshot_json(&bytes).expect("valid snapshot");
        let parsed: SurfaceSnapshot = serde_json::from_slice(&bytes).expect("parse snapshot");
        assert_eq!(parsed, snapshot);
        assert!(validate_snapshot_json(&vec![b' '; MAX_SNAPSHOT_BYTES + 1]).is_err());
        assert!(parse_command(&vec![b' '; MAX_COMMAND_BYTES + 1]).is_err());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn command_parsing_rejects_malformed_and_unknown_requests() {
        let valid = br#"{"schema_version":1,"command":"toggle","request_id":"req-123_abc","created_at":1790000000}"#;
        let command = parse_command(valid).expect("valid command");
        assert_eq!(command.command, "toggle");
        assert_eq!(command.request_id, "req-123_abc");

        let switch_command = parse_command(
            br#"{"schema_version":1,"command":"switch_profile","request_id":"req-4","created_at":1790000000,"profile":"home"}"#,
        )
        .expect("valid switch command");
        assert_eq!(switch_command.command, "switch_profile");
        assert_eq!(switch_command.profile.as_deref(), Some("home"));

        let select_command = parse_command(
            br#"{"schema_version":1,"command":"select_profile","request_id":"req-5","created_at":1790000000,"profile":" home "}"#,
        )
        .expect("valid select command");
        assert_eq!(select_command.command, "select_profile");
        assert_eq!(select_command.profile.as_deref(), Some(" home "));

        let invalid_cases = [
            br#"{"schema_version":2,"command":"toggle","request_id":"req-1","created_at":1}"#.as_slice(),
            br#"{"schema_version":1,"command":"shell","request_id":"req-1","created_at":1}"#.as_slice(),
            br#"{"schema_version":1,"command":"toggle","request_id":"","created_at":1}"#.as_slice(),
            br#"{"schema_version":1,"command":"toggle","request_id":"bad id","created_at":1}"#.as_slice(),
            br#"{"schema_version":1,"command":"toggle","request_id":"req-1","created_at":0}"#.as_slice(),
            br#"{"schema_version":1,"command":"toggle","request_id":"req-1","created_at":1,"extra":true}"#.as_slice(),
            br#"{"schema_version":1,"command":"connect","request_id":"req-1","created_at":1,"profile":"home"}"#.as_slice(),
            br#"{"schema_version":1,"command":"switch_profile","request_id":"req-1","created_at":1,"profile":"   "}"#.as_slice(),
            br#"{"schema_version":1,"command":"switch_profile","request_id":"req-1","created_at":1,"profile":"bad\u0007name"}"#.as_slice(),
            br#"{"schema_version":1,"command":"select_profile","request_id":"req-1","created_at":1}"#.as_slice(),
            br#"{"schema_version":1,"command":"select_profile","request_id":"req-1","created_at":1,"profile":"   "}"#.as_slice(),
            b"not json".as_slice(),
        ];
        for case in invalid_cases {
            assert!(
                parse_command(case).is_err(),
                "accepted {:?}",
                String::from_utf8_lossy(case)
            );
        }
    }

    #[test]
    fn worker_ownership_is_exclusive_and_reclaimable_after_release() {
        let directory = temp_dir("worker-lock");
        let first = try_claim_worker(&directory).expect("first claim owns the worker");
        let lock_path = directory.join(WORKER_LOCK_FILE);
        let mode = fs::metadata(&lock_path)
            .expect("lock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            try_claim_worker(&directory).is_none(),
            "a live owner must block a second worker"
        );
        drop(first);
        assert!(!lock_path.exists(), "release removes the ownership lock");
        fs::write(&lock_path, "999999999").expect("stale lock");
        let second = try_claim_worker(&directory).expect("stale lock is reclaimed");
        drop(second);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn shared_container_path_is_scoped_to_the_widget_extension() {
        let home = Path::new("/Users/example");
        let path = shared_data_dir_for_home(home);
        assert!(path.ends_with(Path::new(
            "Library/Containers/org.ordonnanz.desktop.widgets/Data/Library/Application Support/org.ordonnanz.desktop/native-surfaces"
        )));
        assert!(path.starts_with(home));
    }

    #[test]
    fn swift_surface_sources_declare_version_guards_and_safe_transport() {
        let widget = include_str!("../macos/Widgets/Sources/OrdonnanzConnectionWidget.swift");
        let actions = include_str!("../macos/Shared/Sources/NativeSurfaceActions.swift");
        let store = include_str!("../macos/Widgets/Sources/NativeSurfaceStore.swift");
        let control = include_str!("../macos/Widgets/Sources/OrdonnanzConnectionControl.swift");
        assert!(widget.contains("containerBackground"));
        assert!(widget.contains("supportedFamilies"));
        assert!(widget.contains("Button(intent:"));
        assert!(widget.contains("allowActions"));
        assert!(widget.contains("policy: .after(entry.refreshWindow.upperBound)"));
        assert!(widget.contains("Text(timerInterval: entry.refreshWindow"));
        assert!(widget.contains("Button(intent: RefreshStatusIntent())"));
        assert!(actions.contains("struct RefreshStatusIntent: AppIntent"));
        assert!(widget.contains("style: .relative"));
        assert!(widget.contains("bytesUp"));
        assert!(widget.contains("lifetimeBytesUp"));
        assert!(widget.contains("SelectProfileIntent"));
        assert!(widget.contains("profilePicker"));
        assert!(widget.contains("systemLarge"));
        assert!(widget.contains("WidgetCornerIcon"));
        assert!(widget.contains("workspaceImage"));
        assert!(widget.contains("customIconURL"));
        assert!(widget.contains("WidgetPalette.background"));
        assert!(actions.contains("AppIntent"));
        assert!(actions.contains("SetValueIntent"));
        assert!(actions.contains("SelectProfileIntent"));
        assert!(actions.contains("selectProfile"));
        assert!(actions.contains("recordPendingConnection"));
        assert!(actions.contains("reloadControlSurfaces"));
        assert!(actions.contains("SurfaceActionError"));
        assert!(actions.contains("try queueCommand"));
        assert!(store.contains("stale_after_seconds"));
        assert!(store.contains("host_running"));
        assert!(store.contains("show_profile_name"));
        assert!(store.contains("allow_actions"));
        assert!(store.contains("widget_icon"));
        assert!(store.contains("customIconURL"));
        assert!(store.contains("effectiveConnected"));
        assert!(store.contains("pendingConnection"));
        assert!(store.contains("select_profile"));
        assert!(control.contains("@available(macOS 26.0, *)"));
        assert!(control.contains("ControlWidgetToggle"));
        assert!(!control.contains("shield"));
        assert!(control.contains("bird.fill"));
        for source in [widget, actions, store, control] {
            assert!(!source.contains("print("));
            assert!(!source.contains("password"));
        }
    }
}
