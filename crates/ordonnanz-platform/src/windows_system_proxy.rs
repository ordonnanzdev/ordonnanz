//! Windows per-user system-proxy integration (ADR-0024, WIN-07).
//!
//! Invariants: only the current user's WinINET settings are changed; machine-wide policy
//! (`ProxySettingsPerUser=0`) and inaccessible policy keys are refused without touching
//! proxy state. Before applying anything the previous configuration is persisted in a
//! bounded, schema-versioned snapshot under the daemon state directory, apply is verified
//! by registry readback, partial failures roll back, and disconnect or crash recovery
//! restores the exact snapshot including PAC/auto-detect state. The real backend applies
//! per-connection options through `InternetSetOptionW` (`INTERNET_PER_CONN_OPTION_LIST`)
//! and sends WinINET settings-changed/refresh notifications; an injectable backend keeps
//! the state machine testable on every host.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Persisted Windows proxy snapshot file name under the daemon state directory.
pub const WINDOWS_PROXY_STATE_FILE: &str = "windows-system-proxy.json";
const PROXY_STATE_SCHEMA: u32 = 1;

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const PROXY_TYPE_DIRECT: u32 = 1;
const PROXY_TYPE_PROXY: u32 = 2;
const PROXY_TYPE_AUTO_PROXY_URL: u32 = 4;
const PROXY_TYPE_AUTO_DETECT: u32 = 8;

#[cfg(target_os = "windows")]
const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
#[cfg(target_os = "windows")]
const INTERNET_SETTINGS_POLICY_SUBKEY: &str =
    r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
#[cfg(target_os = "windows")]
const CONNECTIONS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
#[cfg(target_os = "windows")]
const DEFAULT_CONNECTION_SETTINGS_VALUE: &str = "DefaultConnectionSettings";
#[cfg(any(target_os = "windows", test))]
const DEFAULT_CONNECTION_FLAGS_OFFSET: usize = 8;

/// Errors from Windows system-proxy detection, apply or restore.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The current user cannot manage per-user WinINET proxy settings on this host.
    #[error("Windows system proxy unsupported: {0}")]
    Unsupported(String),
    /// WinINET returned a failure from its per-connection API or refresh notification.
    #[error("Windows system proxy WinINET error: {0}")]
    WinInet(String),
    /// A required current-user registry operation failed.
    #[error("Windows system proxy registry error: {0}")]
    Registry(String),
    /// Filesystem error while persisting or recovering a proxy snapshot.
    #[error("Windows system proxy I/O error: {0}")]
    Io(#[from] io::Error),
    /// Saved proxy state is corrupt or does not match the applied readback.
    #[error("Windows system proxy state conflict: {0}")]
    Conflict(String),
}

/// Exact prior per-user WinINET state captured before ordonnanz changes the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsProxySnapshot {
    /// Snapshot schema version.
    pub schema: u32,
    /// Original `ProxyEnable` DWORD when present.
    pub proxy_enable: Option<u32>,
    /// Original `ProxyServer` string when present.
    pub proxy_server: Option<String>,
    /// Original `ProxyOverride` bypass string when present.
    pub proxy_override: Option<String>,
    /// Original `AutoConfigURL` PAC URL when present.
    pub auto_config_url: Option<String>,
    /// Effective WinINET connection flags captured from `DefaultConnectionSettings`.
    pub connection_flags: Option<u32>,
    /// Original auto-detect flag bit when connection flags were available.
    pub auto_detect: Option<bool>,
}

impl WindowsProxySnapshot {
    /// Build an empty per-user snapshot used on a fresh or inaccessible baseline.
    fn empty() -> Self {
        Self {
            schema: PROXY_STATE_SCHEMA,
            proxy_enable: None,
            proxy_server: None,
            proxy_override: None,
            auto_config_url: None,
            connection_flags: None,
            auto_detect: None,
        }
    }
}

impl Default for WindowsProxySnapshot {
    fn default() -> Self {
        Self::empty()
    }
}

/// Proxy options applied through WinINET per-connection options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsProxySpec {
    /// WinINET connection flags (`PROXY_TYPE_*` bits).
    pub flags: u32,
    /// Manual proxy list, for example `http=127.0.0.1:2097;https=...;socks=...`.
    pub proxy_server: String,
    /// Bypass list, usually containing `<local>`.
    pub proxy_override: String,
    /// PAC URL; empty disables PAC while active.
    pub auto_config_url: String,
}

/// Injectable WinINET/registry backend used by [`WindowsSystemProxy`].
pub trait WindowsProxyBackend {
    /// Verify that per-user proxy settings are permitted and readable.
    fn check_policy(&self) -> Result<(), ProxyError>;
    /// Read the current per-user WinINET/registry snapshot.
    fn read_snapshot(&self) -> Result<WindowsProxySnapshot, ProxyError>;
    /// Apply one proxy specification through WinINET and notify WinINET to refresh.
    fn apply_spec(&self, spec: &WindowsProxySpec) -> Result<(), ProxyError>;
    /// Restore the exact configuration captured in `snapshot`.
    fn restore_snapshot(&self, snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError>;
    /// Disable a stale manual loopback proxy pointing at `host:port`, preserving PAC and
    /// auto-detect state. Returns whether a matching stale proxy was found and cleared.
    fn clear_matching(&self, host: &str, port: u16) -> Result<bool, ProxyError>;
}

/// Real Windows WinINET/registry backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemWindowsProxyBackend;

impl SystemWindowsProxyBackend {
    /// Build the system backend.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Snapshot-backed Windows system-proxy controller.
pub struct WindowsSystemProxy<B = SystemWindowsProxyBackend> {
    backend: B,
    state_dir: PathBuf,
    snapshot: Mutex<Option<WindowsProxySnapshot>>,
}

impl WindowsSystemProxy<SystemWindowsProxyBackend> {
    /// Build a controller using the real Windows WinINET/registry backend.
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self::with_backend(SystemWindowsProxyBackend::new(), state_dir)
    }
}

impl<B: WindowsProxyBackend> WindowsSystemProxy<B> {
    /// Build a controller with an injected backend.
    #[must_use]
    pub fn with_backend(backend: B, state_dir: PathBuf) -> Self {
        Self {
            backend,
            state_dir,
            snapshot: Mutex::new(None),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join(WINDOWS_PROXY_STATE_FILE)
    }

    fn write_state(&self, snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
        write_private_state(&self.state_path(), snapshot)
    }

    fn remove_state(&self) {
        let _ = std::fs::remove_file(self.state_path());
    }

    fn load_state(&self) -> Result<Option<WindowsProxySnapshot>, ProxyError> {
        load_state_file(&self.state_path())
    }

    /// Whether this controller currently holds an applied snapshot.
    pub fn is_enabled(&self) -> bool {
        match self.snapshot.lock() {
            Ok(guard) => guard.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        }
    }

    fn commit(&self, snapshot: WindowsProxySnapshot) {
        match self.snapshot.lock() {
            Ok(mut guard) => *guard = Some(snapshot),
            Err(poisoned) => *poisoned.into_inner() = Some(snapshot),
        }
    }

    /// Apply the local mixed proxy endpoint through WinINET for the current user.
    ///
    /// # Errors
    ///
    /// Returns a policy refusal, snapshot/apply/readback failure, or rollback error when any
    /// step fails. Every partial change is rolled back and the recovery snapshot is removed.
    pub fn enable(&mut self, host: &str, port: u16) -> Result<(), ProxyError> {
        let host = host.trim();
        validate_endpoint(host, port)?;
        if self.is_enabled() {
            return Ok(());
        }
        if let Some(stale) = self.load_state()? {
            self.backend.restore_snapshot(&stale)?;
            self.remove_state();
        }
        self.backend.check_policy()?;
        let snapshot = self.backend.read_snapshot()?;
        if snapshot.schema != PROXY_STATE_SCHEMA {
            return Err(ProxyError::Conflict(format!(
                "unsupported proxy snapshot schema {}",
                snapshot.schema
            )));
        }
        let bypass = desired_bypass(snapshot.proxy_override.as_deref());
        let spec = WindowsProxySpec {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            proxy_server: manual_proxy_server(host, port),
            proxy_override: bypass,
            auto_config_url: String::new(),
        };
        self.write_state(&snapshot)?;
        if let Err(error) = self.backend.apply_spec(&spec) {
            let _ = self.backend.restore_snapshot(&snapshot);
            self.remove_state();
            return Err(error);
        }
        let readback = match self.backend.read_snapshot() {
            Ok(readback) => readback,
            Err(error) => {
                let _ = self.backend.restore_snapshot(&snapshot);
                self.remove_state();
                return Err(error);
            }
        };
        if !readback_matches_spec(&readback, &spec) {
            let _ = self.backend.restore_snapshot(&snapshot);
            self.remove_state();
            return Err(ProxyError::Conflict(format!(
                "proxy readback did not match the requested local endpoint {host}:{port}"
            )));
        }
        self.commit(snapshot);
        Ok(())
    }

    /// Restore the exact snapshot captured by the last successful [`Self::enable`].
    ///
    /// # Errors
    ///
    /// Returns a restore error and keeps the recovery snapshot when restoration fails.
    pub fn disable(&mut self) -> Result<(), ProxyError> {
        let Some(snapshot) = self.load_state()? else {
            match self.snapshot.lock() {
                Ok(mut guard) => *guard = None,
                Err(poisoned) => *poisoned.into_inner() = None,
            }
            return Ok(());
        };
        self.backend.restore_snapshot(&snapshot)?;
        self.remove_state();
        match self.snapshot.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        Ok(())
    }
}

/// Check whether the current Windows user can use per-user WinINET proxy settings.
///
/// # Errors
///
/// Returns [`ProxyError::Unsupported`] on non-Windows hosts or when machine-wide proxy
/// policy or an inaccessible policy key blocks per-user configuration.
pub fn check_current_user_support() -> Result<(), ProxyError> {
    let backend = SystemWindowsProxyBackend::new();
    backend.check_policy()?;
    let _ = backend.read_snapshot()?;
    Ok(())
}

/// Restore a stale Windows proxy snapshot left by a crashed daemon.
///
/// # Errors
///
/// Returns an error when the saved snapshot cannot be read or restored; it is kept.
pub fn recover_stale(state_dir: &Path) -> Result<bool, ProxyError> {
    recover_stale_with_backend(&SystemWindowsProxyBackend::new(), state_dir)
}

/// Restore a stale snapshot using an injected backend.
///
/// # Errors
///
/// Returns an error when the saved snapshot cannot be read or restored; it is kept.
pub fn recover_stale_with_backend<B: WindowsProxyBackend>(
    backend: &B,
    state_dir: &Path,
) -> Result<bool, ProxyError> {
    let state_path = state_dir.join(WINDOWS_PROXY_STATE_FILE);
    let Some(snapshot) = load_state_file(&state_path)? else {
        return Ok(false);
    };
    backend.restore_snapshot(&snapshot)?;
    let _ = std::fs::remove_file(&state_path);
    Ok(true)
}

/// Clear a matching stale manual loopback proxy for the current user (orphan cleanup).
///
/// # Errors
///
/// Returns a backend policy or WinINET/registry error.
pub fn clear_matching_current(host: &str, port: u16) -> Result<bool, ProxyError> {
    SystemWindowsProxyBackend::new().clear_matching(host, port)
}

fn validate_endpoint(host: &str, port: u16) -> Result<(), ProxyError> {
    if host.is_empty()
        || host.len() > 253
        || port < 1024
        || host.chars().any(|character| {
            character.is_control()
                || character.is_whitespace()
                || matches!(character, ';' | '=' | '/' | '\\')
        })
    {
        return Err(ProxyError::Unsupported(
            "system proxy host and a non-privileged port (>= 1024) are required".to_string(),
        ));
    }
    Ok(())
}

fn manual_proxy_server(host: &str, port: u16) -> String {
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    format!("http={authority};https={authority};socks={authority}")
}

fn desired_bypass(existing: Option<&str>) -> String {
    let trimmed = existing.unwrap_or_default().trim();
    if trimmed.is_empty() {
        return "<local>".to_string();
    }
    if trimmed
        .split(';')
        .any(|entry| entry.trim().eq_ignore_ascii_case("<local>"))
    {
        return trimmed.to_string();
    }
    format!("{trimmed};<local>")
}

fn readback_matches_spec(readback: &WindowsProxySnapshot, spec: &WindowsProxySpec) -> bool {
    readback.proxy_enable == Some(1)
        && readback.proxy_server.as_deref() == Some(spec.proxy_server.as_str())
        && readback.proxy_override.as_deref() == Some(spec.proxy_override.as_str())
        && readback
            .auto_config_url
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        && readback.connection_flags.is_none_or(|flags| {
            flags & PROXY_TYPE_PROXY != 0
                && flags & (PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT) == 0
        })
}

/// Whether a WinINET `ProxyServer` value contains only endpoints matching `host:port`.
#[cfg(any(target_os = "windows", test))]
fn proxy_server_matches(server: &str, host: &str, port: u16) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let expected = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut found = false;
    for raw in server.split(';') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let address = entry
            .split_once('=')
            .map_or(entry, |(_, address)| address)
            .trim()
            .to_ascii_lowercase();
        if address != expected {
            return false;
        }
        found = true;
    }
    found
}

#[cfg(any(target_os = "windows", test))]
fn parse_connection_flags(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < DEFAULT_CONNECTION_FLAGS_OFFSET + 4 {
        return None;
    }
    Some(u32::from_le_bytes([
        bytes[DEFAULT_CONNECTION_FLAGS_OFFSET],
        bytes[DEFAULT_CONNECTION_FLAGS_OFFSET + 1],
        bytes[DEFAULT_CONNECTION_FLAGS_OFFSET + 2],
        bytes[DEFAULT_CONNECTION_FLAGS_OFFSET + 3],
    ]))
}

#[cfg(any(target_os = "windows", test))]
fn snapshot_flags(snapshot: &WindowsProxySnapshot) -> u32 {
    if let Some(flags) = snapshot.connection_flags {
        return flags;
    }
    let mut flags = PROXY_TYPE_DIRECT;
    if snapshot.proxy_enable == Some(1)
        && snapshot
            .proxy_server
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
    {
        flags |= PROXY_TYPE_PROXY;
    }
    if snapshot
        .auto_config_url
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
    {
        flags |= PROXY_TYPE_AUTO_PROXY_URL;
    }
    if snapshot.auto_detect.unwrap_or(false) {
        flags |= PROXY_TYPE_AUTO_DETECT;
    }
    flags
}

fn write_private_state(path: &Path, snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec(snapshot).map_err(|error| {
        ProxyError::Conflict(format!("cannot serialize proxy snapshot: {error}"))
    })?;
    if bytes.len() > 64 * 1024 {
        return Err(ProxyError::Conflict(
            "proxy snapshot exceeds size bound".to_string(),
        ));
    }
    let temporary = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    use std::io::Write as _;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)?;
    Ok(())
}

fn load_state_file(path: &Path) -> Result<Option<WindowsProxySnapshot>, ProxyError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() > 64 * 1024 {
        return Err(ProxyError::Conflict(
            "proxy snapshot exceeds size bound".to_string(),
        ));
    }
    let snapshot: WindowsProxySnapshot = serde_json::from_slice(&bytes)
        .map_err(|error| ProxyError::Conflict(format!("corrupt proxy snapshot file: {error}")))?;
    if snapshot.schema != PROXY_STATE_SCHEMA {
        return Err(ProxyError::Conflict(format!(
            "unsupported proxy snapshot schema {}",
            snapshot.schema
        )));
    }
    Ok(Some(snapshot))
}

#[cfg(target_os = "windows")]
mod system {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL,
        INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
        INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER, InternetSetOptionW,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
        REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW,
    };

    use super::{
        CONNECTIONS_SUBKEY, DEFAULT_CONNECTION_SETTINGS_VALUE, INTERNET_SETTINGS_POLICY_SUBKEY,
        INTERNET_SETTINGS_SUBKEY, PROXY_STATE_SCHEMA, PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_DIRECT,
        PROXY_TYPE_PROXY, ProxyError, WindowsProxySnapshot, WindowsProxySpec,
        parse_connection_flags, proxy_server_matches, snapshot_flags,
    };

    fn wide(value: &str) -> Vec<u16> {
        std::ffi::OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn registry_error(operation: &str, status: WIN32_ERROR) -> ProxyError {
        ProxyError::Registry(format!(
            "{operation} failed: {}",
            io::Error::from_raw_os_error(status as i32)
        ))
    }

    struct RegistryKey(HKEY);

    impl Drop for RegistryKey {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by a successful registry open/create call and
            // is closed exactly once while the wrapper is dropped.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open_key(root: HKEY, subkey: &str, access: u32) -> Result<Option<RegistryKey>, ProxyError> {
        let subkey_wide = wide(subkey);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: `subkey_wide` is NUL-terminated and `key` is a valid out pointer.
        let status = unsafe { RegOpenKeyExW(root, subkey_wide.as_ptr(), 0, access, &mut key) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(registry_error(
                "opening Internet Settings registry key",
                status,
            ));
        }
        Ok(Some(RegistryKey(key)))
    }

    fn read_registry_value(key: HKEY, name: &str) -> Result<Option<(u32, Vec<u8>)>, ProxyError> {
        let name_wide = wide(name);
        let mut value_type = 0_u32;
        let mut size = 0_u32;
        // SAFETY: `key` is an open registry key, `name_wide` is NUL-terminated, and the
        // optional pointers/size output are valid for this query.
        let status = unsafe {
            RegQueryValueExW(
                key,
                name_wide.as_ptr(),
                ptr::null(),
                &mut value_type,
                ptr::null_mut(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(registry_error(
                "querying Windows proxy registry value",
                status,
            ));
        }
        let mut data = vec![0_u8; size as usize];
        if size > 0 {
            // SAFETY: `key` and `name_wide` remain valid; `data` has `size` writable bytes.
            let status = unsafe {
                RegQueryValueExW(
                    key,
                    name_wide.as_ptr(),
                    ptr::null(),
                    &mut value_type,
                    data.as_mut_ptr(),
                    &mut size,
                )
            };
            if status != 0 {
                return Err(registry_error(
                    "reading Windows proxy registry value",
                    status,
                ));
            }
            data.truncate(size as usize);
        }
        Ok(Some((value_type, data)))
    }

    fn decode_dword(entry: Option<(u32, Vec<u8>)>) -> Option<u32> {
        let (value_type, data) = entry?;
        if value_type != REG_DWORD || data.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }

    fn decode_string(entry: Option<(u32, Vec<u8>)>) -> Option<String> {
        let (value_type, data) = entry?;
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return None;
        }
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    fn set_dword(key: HKEY, name: &str, value: u32) -> Result<(), ProxyError> {
        let name_wide = wide(name);
        // SAFETY: `key` is open with KEY_SET_VALUE, `name_wide` is NUL-terminated and the
        // four-byte DWORD pointer is valid for the call duration.
        let status = unsafe {
            RegSetValueExW(
                key,
                name_wide.as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if status != 0 {
            return Err(registry_error("writing Windows proxy DWORD", status));
        }
        Ok(())
    }

    fn set_string(key: HKEY, name: &str, value: &str) -> Result<(), ProxyError> {
        let name_wide = wide(name);
        let value_wide = wide(value);
        let bytes = value_wide.len() * std::mem::size_of::<u16>();
        // SAFETY: `key` is open with KEY_SET_VALUE, both strings are NUL-terminated, and
        // `value_wide` provides `bytes` contiguous initialized bytes for the call.
        let status = unsafe {
            RegSetValueExW(
                key,
                name_wide.as_ptr(),
                0,
                REG_SZ,
                value_wide.as_ptr().cast::<u8>(),
                bytes as u32,
            )
        };
        if status != 0 {
            return Err(registry_error("writing Windows proxy string", status));
        }
        Ok(())
    }

    fn delete_value(key: HKEY, name: &str) -> Result<(), ProxyError> {
        let name_wide = wide(name);
        // SAFETY: `key` is open with KEY_SET_VALUE and `name_wide` is NUL-terminated.
        let status = unsafe { RegDeleteValueW(key, name_wide.as_ptr()) };
        if status != 0 && status != ERROR_FILE_NOT_FOUND {
            return Err(registry_error(
                "deleting Windows proxy registry value",
                status,
            ));
        }
        Ok(())
    }

    fn reconcile_legacy(
        proxy_enable: Option<u32>,
        proxy_server: Option<&str>,
        proxy_override: Option<&str>,
        auto_config_url: Option<&str>,
    ) -> Result<(), ProxyError> {
        let Some(key) = open_key(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS_SUBKEY,
            KEY_READ | KEY_SET_VALUE,
        )?
        else {
            return Err(ProxyError::Registry(
                "current-user Internet Settings registry key is missing".to_string(),
            ));
        };
        match proxy_enable {
            Some(value) => set_dword(key.0, "ProxyEnable", value)?,
            None => delete_value(key.0, "ProxyEnable")?,
        }
        match proxy_server.filter(|value| !value.is_empty()) {
            Some(value) => set_string(key.0, "ProxyServer", value)?,
            None => delete_value(key.0, "ProxyServer")?,
        }
        match proxy_override.filter(|value| !value.is_empty()) {
            Some(value) => set_string(key.0, "ProxyOverride", value)?,
            None => delete_value(key.0, "ProxyOverride")?,
        }
        match auto_config_url.filter(|value| !value.trim().is_empty()) {
            Some(value) => set_string(key.0, "AutoConfigURL", value)?,
            None => delete_value(key.0, "AutoConfigURL")?,
        }
        Ok(())
    }

    fn apply_wininet_options(spec: &WindowsProxySpec) -> Result<(), ProxyError> {
        let server = wide(&spec.proxy_server);
        let bypass = wide(&spec.proxy_override);
        let auto_config = wide(&spec.auto_config_url);
        let mut options = [
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    dwValue: spec.flags,
                },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_SERVER,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: server.as_ptr() as *mut u16,
                },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: bypass.as_ptr() as *mut u16,
                },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: auto_config.as_ptr() as *mut u16,
                },
            },
        ];
        let list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: ptr::null_mut(),
            dwOptionCount: options.len() as u32,
            dwOptionError: 0,
            pOptions: options.as_mut_ptr(),
        };
        // SAFETY: the list and option array are initialized and remain alive for the call;
        // `pszConnection` null targets the current user's LAN connection settings.
        let ok = unsafe {
            InternetSetOptionW(
                ptr::null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&list as *const INTERNET_PER_CONN_OPTION_LISTW).cast::<c_void>(),
                list.dwSize,
            )
        };
        if ok == 0 {
            return Err(ProxyError::WinInet(format!(
                "InternetSetOptionW per-connection update failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn notify_refresh() -> Result<(), ProxyError> {
        for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            // SAFETY: WinINET accepts null Internet handles, buffer and length zero for
            // these notification-only options.
            let ok = unsafe { InternetSetOptionW(ptr::null(), option, ptr::null(), 0) };
            if ok == 0 {
                return Err(ProxyError::WinInet(format!(
                    "WinINET refresh notification {option} failed: {}",
                    io::Error::last_os_error()
                )));
            }
        }
        Ok(())
    }

    fn restore_exact(snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
        let flags = snapshot_flags(snapshot);
        let spec = WindowsProxySpec {
            flags,
            proxy_server: snapshot.proxy_server.clone().unwrap_or_default(),
            proxy_override: snapshot.proxy_override.clone().unwrap_or_default(),
            auto_config_url: if flags & super::PROXY_TYPE_AUTO_PROXY_URL != 0 {
                snapshot.auto_config_url.clone().unwrap_or_default()
            } else {
                String::new()
            },
        };
        apply_wininet_options(&spec)?;
        reconcile_legacy(
            snapshot.proxy_enable,
            snapshot.proxy_server.as_deref(),
            snapshot.proxy_override.as_deref(),
            snapshot.auto_config_url.as_deref(),
        )?;
        notify_refresh()
    }

    fn read_snapshot_from_registry() -> Result<WindowsProxySnapshot, ProxyError> {
        let Some(key) = open_key(HKEY_CURRENT_USER, INTERNET_SETTINGS_SUBKEY, KEY_READ)? else {
            return Ok(WindowsProxySnapshot::empty());
        };
        let proxy_enable = decode_dword(read_registry_value(key.0, "ProxyEnable")?);
        let proxy_server = decode_string(read_registry_value(key.0, "ProxyServer")?);
        let proxy_override = decode_string(read_registry_value(key.0, "ProxyOverride")?);
        let auto_config_url = decode_string(read_registry_value(key.0, "AutoConfigURL")?);
        let connection_flags = match open_key(HKEY_CURRENT_USER, CONNECTIONS_SUBKEY, KEY_READ)? {
            Some(connections) => {
                let entry = read_registry_value(connections.0, DEFAULT_CONNECTION_SETTINGS_VALUE)?;
                let bytes = entry.and_then(|(value_type, data)| {
                    // DefaultConnectionSettings is a REG_BINARY blob; tolerate environments
                    // storing a zero-length or non-binary value by treating flags as absent.
                    (value_type == 3).then_some(data)
                });
                bytes.as_deref().and_then(parse_connection_flags)
            }
            None => None,
        };
        let auto_detect = connection_flags.map(|flags| flags & PROXY_TYPE_AUTO_DETECT != 0);
        Ok(WindowsProxySnapshot {
            schema: PROXY_STATE_SCHEMA,
            proxy_enable,
            proxy_server,
            proxy_override,
            auto_config_url,
            connection_flags,
            auto_detect,
        })
    }

    pub(super) fn policy_check() -> Result<(), ProxyError> {
        for subkey in [INTERNET_SETTINGS_POLICY_SUBKEY, INTERNET_SETTINGS_SUBKEY] {
            let Some(key) = open_key(HKEY_LOCAL_MACHINE, subkey, KEY_QUERY_VALUE)
                .map_err(|error| {
                    ProxyError::Unsupported(format!(
                        "cannot read machine-wide proxy policy ({error}); per-user system proxy is unavailable without administrator access"
                    ))
                })?
            else {
                continue;
            };
            let value = decode_dword(read_registry_value(key.0, "ProxySettingsPerUser")?);
            if value == Some(0) {
                return Err(ProxyError::Unsupported(
                    "Windows proxy settings are machine-wide (ProxySettingsPerUser=0); per-user system proxy requires an administrator or policy change and will not overwrite machine-wide policy".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn read_snapshot() -> Result<WindowsProxySnapshot, ProxyError> {
        read_snapshot_from_registry()
    }

    pub(super) fn apply_spec(spec: &WindowsProxySpec) -> Result<(), ProxyError> {
        apply_wininet_options(spec)?;
        reconcile_legacy(
            Some(1),
            Some(spec.proxy_server.as_str()),
            Some(spec.proxy_override.as_str()),
            (!spec.auto_config_url.trim().is_empty()).then_some(spec.auto_config_url.as_str()),
        )?;
        notify_refresh()
    }

    pub(super) fn restore_snapshot(snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
        restore_exact(snapshot)
    }

    pub(super) fn clear_matching(host: &str, port: u16) -> Result<bool, ProxyError> {
        let current = read_snapshot_from_registry()?;
        if current.proxy_enable != Some(1) {
            return Ok(false);
        }
        let Some(server) = current.proxy_server.as_deref() else {
            return Ok(false);
        };
        if !proxy_server_matches(server, host, port) {
            return Ok(false);
        }
        let flags = snapshot_flags(&current);
        let cleared = WindowsProxySnapshot {
            schema: PROXY_STATE_SCHEMA,
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
            auto_config_url: current.auto_config_url.clone(),
            connection_flags: Some((flags & !PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT),
            auto_detect: current.auto_detect,
        };
        restore_exact(&cleared)?;
        Ok(true)
    }
}

#[cfg(not(target_os = "windows"))]
mod system {
    use super::{ProxyError, WindowsProxySnapshot, WindowsProxySpec};

    fn unavailable() -> ProxyError {
        ProxyError::Unsupported(
            "Windows per-user system proxy is only available on Windows".to_string(),
        )
    }

    pub(super) fn policy_check() -> Result<(), ProxyError> {
        Err(unavailable())
    }

    pub(super) fn read_snapshot() -> Result<WindowsProxySnapshot, ProxyError> {
        Err(unavailable())
    }

    pub(super) fn apply_spec(_spec: &WindowsProxySpec) -> Result<(), ProxyError> {
        Err(unavailable())
    }

    pub(super) fn restore_snapshot(_snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
        Err(unavailable())
    }

    pub(super) fn clear_matching(_host: &str, _port: u16) -> Result<bool, ProxyError> {
        Err(unavailable())
    }
}

impl WindowsProxyBackend for SystemWindowsProxyBackend {
    fn check_policy(&self) -> Result<(), ProxyError> {
        system::policy_check()
    }

    fn read_snapshot(&self) -> Result<WindowsProxySnapshot, ProxyError> {
        system::read_snapshot()
    }

    fn apply_spec(&self, spec: &WindowsProxySpec) -> Result<(), ProxyError> {
        system::apply_spec(spec)
    }

    fn restore_snapshot(&self, snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
        system::restore_snapshot(snapshot)
    }

    fn clear_matching(&self, host: &str, port: u16) -> Result<bool, ProxyError> {
        system::clear_matching(host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct FakeState {
        snapshot: WindowsProxySnapshot,
        applied: Vec<WindowsProxySpec>,
        restored: Vec<WindowsProxySnapshot>,
        fail_apply: bool,
        fail_readback: bool,
        fail_policy: bool,
        cleared: Vec<(String, u16)>,
        clear_result: bool,
    }

    #[derive(Clone, Default)]
    struct FakeBackend {
        state: Arc<Mutex<FakeState>>,
    }

    impl FakeBackend {
        fn with_snapshot(snapshot: WindowsProxySnapshot) -> Self {
            let backend = Self::default();
            {
                let mut state = backend.state.lock().expect("fake state");
                state.snapshot = snapshot;
            }
            backend
        }

        fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.state.lock().expect("fake state")
        }
    }

    impl WindowsProxyBackend for FakeBackend {
        fn check_policy(&self) -> Result<(), ProxyError> {
            if self.state().fail_policy {
                return Err(ProxyError::Unsupported("machine-wide policy".to_string()));
            }
            Ok(())
        }

        fn read_snapshot(&self) -> Result<WindowsProxySnapshot, ProxyError> {
            let state = self.state();
            let mut snapshot = state.snapshot.clone();
            if state.fail_readback && snapshot.proxy_enable == Some(1) {
                snapshot.proxy_server =
                    Some("http=127.0.0.1:1;https=127.0.0.1:1;socks=127.0.0.1:1".to_string());
            }
            Ok(snapshot)
        }

        fn apply_spec(&self, spec: &WindowsProxySpec) -> Result<(), ProxyError> {
            let mut state = self.state();
            if state.fail_apply {
                return Err(ProxyError::WinInet("injected apply failure".to_string()));
            }
            state.applied.push(spec.clone());
            state.snapshot.proxy_enable = Some(1);
            state.snapshot.proxy_server = Some(spec.proxy_server.clone());
            state.snapshot.proxy_override = Some(spec.proxy_override.clone());
            state.snapshot.auto_config_url = None;
            state.snapshot.connection_flags = Some(spec.flags);
            state.snapshot.auto_detect = Some(false);
            Ok(())
        }

        fn restore_snapshot(&self, snapshot: &WindowsProxySnapshot) -> Result<(), ProxyError> {
            let mut state = self.state();
            state.restored.push(snapshot.clone());
            state.snapshot = snapshot.clone();
            Ok(())
        }

        fn clear_matching(&self, host: &str, port: u16) -> Result<bool, ProxyError> {
            let mut state = self.state();
            state.cleared.push((host.to_string(), port));
            Ok(state.clear_result)
        }
    }

    fn state_dir() -> PathBuf {
        let address = Box::into_raw(Box::new(0_u8)) as usize;
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-windows-proxy-{}-{address}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("temp state dir");
        directory
    }

    fn baseline() -> WindowsProxySnapshot {
        WindowsProxySnapshot {
            schema: PROXY_STATE_SCHEMA,
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: Some("*.local".to_string()),
            auto_config_url: Some("http://wpad.example/proxy.pac".to_string()),
            connection_flags: Some(
                PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT,
            ),
            auto_detect: Some(true),
        }
    }

    #[test]
    fn parses_binary_connection_flags_and_formats_proxy_endpoints() {
        let bytes = [
            0x46, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
        ];
        assert_eq!(parse_connection_flags(&bytes), Some(9));
        assert_eq!(parse_connection_flags(&bytes[..8]), None);
        assert_eq!(
            manual_proxy_server("127.0.0.1", 2090),
            "http=127.0.0.1:2090;https=127.0.0.1:2090;socks=127.0.0.1:2090"
        );
        assert_eq!(
            manual_proxy_server("::1", 2090),
            "http=[::1]:2090;https=[::1]:2090;socks=[::1]:2090"
        );
        assert_eq!(desired_bypass(None), "<local>");
        assert_eq!(desired_bypass(Some("*.local")), "*.local;<local>");
        assert_eq!(desired_bypass(Some("<local>;*.local")), "<local>;*.local");
        assert!(proxy_server_matches(
            "http=127.0.0.1:2090;https=127.0.0.1:2090;socks=127.0.0.1:2090",
            "127.0.0.1",
            2090
        ));
        assert!(proxy_server_matches("127.0.0.1:2090", "127.0.0.1", 2090));
        assert!(!proxy_server_matches(
            "http=127.0.0.1:2090;https=127.0.0.1:2091",
            "127.0.0.1",
            2090
        ));
        assert!(!proxy_server_matches(
            "http=127.0.0.1:2090",
            "127.0.0.1",
            2091
        ));
        let derived = WindowsProxySnapshot {
            schema: PROXY_STATE_SCHEMA,
            proxy_enable: Some(1),
            proxy_server: Some("127.0.0.1:2090".to_string()),
            proxy_override: None,
            auto_config_url: None,
            connection_flags: None,
            auto_detect: None,
        };
        assert_eq!(
            snapshot_flags(&derived),
            PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY
        );
    }

    #[test]
    fn enable_snapshots_applies_reads_back_and_disable_restores_exact_configuration() {
        let directory = state_dir();
        let backend = FakeBackend::with_snapshot(baseline());
        let mut proxy = WindowsSystemProxy::with_backend(backend.clone(), directory.clone());
        proxy.enable("127.0.0.1", 2090).expect("enable");
        assert!(proxy.is_enabled());
        let applied = backend.state().applied.clone();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].flags, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY);
        assert_eq!(applied[0].proxy_override, "*.local;<local>");
        assert_eq!(applied[0].auto_config_url, "");
        assert!(directory.join(WINDOWS_PROXY_STATE_FILE).exists());
        proxy.disable().expect("disable");
        assert!(!proxy.is_enabled());
        assert_eq!(backend.state().restored, vec![baseline()]);
        assert!(!directory.join(WINDOWS_PROXY_STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn policy_refusal_leaves_proxy_untouched_and_writes_no_snapshot() {
        let directory = state_dir();
        let backend = FakeBackend::with_snapshot(baseline());
        backend.state().fail_policy = true;
        let mut proxy = WindowsSystemProxy::with_backend(backend.clone(), directory.clone());
        let error = proxy.enable("127.0.0.1", 2090).expect_err("policy refusal");
        assert!(error.to_string().contains("machine-wide policy"));
        assert!(backend.state().applied.is_empty());
        assert!(!directory.join(WINDOWS_PROXY_STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn apply_failure_and_readback_mismatch_roll_back_and_remove_snapshot() {
        let directory = state_dir();
        let backend = FakeBackend::with_snapshot(baseline());
        backend.state().fail_apply = true;
        let mut proxy = WindowsSystemProxy::with_backend(backend.clone(), directory.clone());
        assert!(proxy.enable("127.0.0.1", 2090).is_err());
        assert!(backend.state().applied.is_empty());
        assert_eq!(backend.state().restored, vec![baseline()]);
        assert!(!directory.join(WINDOWS_PROXY_STATE_FILE).exists());

        backend.state().fail_apply = false;
        backend.state().restored.clear();
        backend.state().fail_readback = true;
        let mut proxy = WindowsSystemProxy::with_backend(backend.clone(), directory.clone());
        let error = proxy
            .enable("127.0.0.1", 2090)
            .expect_err("readback mismatch");
        assert!(error.to_string().contains("readback did not match"));
        assert_eq!(backend.state().applied.len(), 1);
        assert_eq!(backend.state().restored, vec![baseline()]);
        assert!(!directory.join(WINDOWS_PROXY_STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn stale_snapshot_is_recovered_and_removed_on_next_start() {
        let directory = state_dir();
        let snapshot = baseline();
        write_private_state(&directory.join(WINDOWS_PROXY_STATE_FILE), &snapshot)
            .expect("write stale snapshot");
        let backend = FakeBackend::default();
        assert!(recover_stale_with_backend(&backend, &directory).expect("recover stale"));
        assert_eq!(backend.state().restored, vec![snapshot]);
        assert!(!directory.join(WINDOWS_PROXY_STATE_FILE).exists());
        assert!(!recover_stale_with_backend(&backend, &directory).expect("no stale snapshot"));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn enable_recovers_stale_snapshot_before_capturing_new_state() {
        let directory = state_dir();
        let stale = baseline();
        write_private_state(&directory.join(WINDOWS_PROXY_STATE_FILE), &stale)
            .expect("write stale snapshot");
        let backend = FakeBackend::with_snapshot(baseline());
        backend.state().snapshot = WindowsProxySnapshot {
            schema: PROXY_STATE_SCHEMA,
            proxy_enable: Some(1),
            proxy_server: Some(
                "http=127.0.0.1:2090;https=127.0.0.1:2090;socks=127.0.0.1:2090".to_string(),
            ),
            proxy_override: Some("<local>".to_string()),
            auto_config_url: None,
            connection_flags: Some(PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY),
            auto_detect: Some(false),
        };
        let mut proxy = WindowsSystemProxy::with_backend(backend.clone(), directory.clone());
        proxy.enable("127.0.0.1", 2091).expect("enable");
        assert_eq!(backend.state().restored[0], stale);
        assert_eq!(
            backend.state().snapshot.proxy_server.as_deref(),
            Some("http=127.0.0.1:2091;https=127.0.0.1:2091;socks=127.0.0.1:2091")
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn restore_rejects_corrupt_or_unsupported_snapshot_state() {
        let directory = state_dir();
        let path = directory.join(WINDOWS_PROXY_STATE_FILE);
        std::fs::write(&path, b"{broken").expect("write corrupt state");
        assert!(load_state_file(&path).is_err());
        let mut wrong = baseline();
        wrong.schema = 99;
        std::fs::write(&path, serde_json::to_vec(&wrong).expect("json")).expect("write wrong");
        assert!(load_state_file(&path).is_err());
        let _ = std::fs::remove_dir_all(directory);
    }
}
