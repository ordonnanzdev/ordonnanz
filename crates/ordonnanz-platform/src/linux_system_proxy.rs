//! Runtime-detected GNOME/KDE system-proxy integration for Linux (ADR-0023 / UI-60).
//!
//! Only GNOME-family sessions with `gsettings` and KDE Plasma sessions with
//! `kwriteconfig`/`kreadconfig` are supported. Snapshots persist non-secret changed values
//! under the daemon state directory with mode 0600, verify apply by readback, roll back on
//! partial failure and restore on disable or crash recovery.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::linux_resolver::{ResolverRunner, SystemResolverRunner};

/// Persisted proxy snapshot file name under the daemon state directory.
pub const PROXY_STATE_FILE: &str = "linux-system-proxy.json";
const PROXY_STATE_SCHEMA: u32 = 1;
const GSETTINGS_CANDIDATES: &[&str] = &["/usr/bin/gsettings", "/bin/gsettings"];
const KWRITE6_CANDIDATES: &[&str] = &["/usr/bin/kwriteconfig6", "/bin/kwriteconfig6"];
const KREAD6_CANDIDATES: &[&str] = &["/usr/bin/kreadconfig6", "/bin/kreadconfig6"];
const KWRITE5_CANDIDATES: &[&str] = &["/usr/bin/kwriteconfig5", "/bin/kwriteconfig5"];
const KREAD5_CANDIDATES: &[&str] = &["/usr/bin/kreadconfig5", "/bin/kreadconfig5"];
const KDE_GROUP: &str = "Proxy Settings";
const KDE_FILE: &str = "kioslaverc";

const GNOME_KEYS: &[(&str, &str)] = &[
    ("org.gnome.system.proxy", "mode"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
];
const KDE_KEYS: &[&str] = &["ProxyType", "httpProxy", "httpsProxy", "socksProxy"];

/// Session information passed by the application (crates never read environment variables).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopSession {
    /// Value of `XDG_CURRENT_DESKTOP`, when set.
    pub current_desktop: Option<String>,
}

/// Detected Linux desktop proxy backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyBackend {
    /// GNOME-family session using `gsettings`.
    Gnome,
    /// KDE Plasma session using `kioslaverc` via kwriteconfig/kreadconfig.
    Kde,
}

impl ProxyBackend {
    /// Stable lowercase name used in state and capability detail.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gnome => "gnome",
            Self::Kde => "kde",
        }
    }

    fn from_state(value: &str) -> Option<Self> {
        match value {
            "gnome" => Some(Self::Gnome),
            "kde" => Some(Self::Kde),
            _ => None,
        }
    }
}

/// Errors from Linux system-proxy detection, apply or restore.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// A command failed or returned non-zero.
    #[error("system proxy command `{program}` failed: {detail}")]
    Command {
        /// Absolute command path.
        program: String,
        /// Redacted stderr/stdout detail.
        detail: String,
    },
    /// Filesystem error while persisting proxy state.
    #[error("system proxy I/O error: {0}")]
    Io(#[from] io::Error),
    /// No supported desktop backend/session was detected.
    #[error("system proxy unsupported: {0}")]
    Unsupported(String),
    /// Saved proxy state is corrupt or conflicts with current targets.
    #[error("system proxy state conflict: {0}")]
    Conflict(String),
}

fn command_error(program: &str, error: io::Error) -> ProxyError {
    let mut detail = String::new();
    for character in error.to_string().chars() {
        if character.is_control() {
            detail.push(' ');
        } else {
            detail.push(character);
        }
        if detail.len() >= 240 {
            break;
        }
    }
    ProxyError::Command {
        program: program.to_string(),
        detail: detail.trim().to_string(),
    }
}

fn sanitize_text(text: &str, limit: usize) -> String {
    let mut output = String::new();
    for character in text.chars() {
        if character.is_control() {
            output.push(' ');
        } else {
            output.push(character);
        }
        if output.len() >= limit {
            break;
        }
    }
    output.trim().to_string()
}

fn run(
    runner: &dyn ResolverRunner,
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<String, ProxyError> {
    let args: Vec<String> = args.iter().map(|value| (*value).to_string()).collect();
    runner
        .run(program, &args, stdin)
        .map_err(|error| command_error(program, error))
}

fn first_existing(runner: &dyn ResolverRunner, candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .map(Path::new)
        .find(|candidate| runner.exists(candidate))
        .map(|candidate| candidate.to_string_lossy().into_owned())
}

fn kde_tools(runner: &dyn ResolverRunner) -> Option<(String, String)> {
    if let (Some(write), Some(read)) = (
        first_existing(runner, KWRITE6_CANDIDATES),
        first_existing(runner, KREAD6_CANDIDATES),
    ) {
        return Some((write, read));
    }
    if let (Some(write), Some(read)) = (
        first_existing(runner, KWRITE5_CANDIDATES),
        first_existing(runner, KREAD5_CANDIDATES),
    ) {
        return Some((write, read));
    }
    None
}

impl DesktopSession {
    /// Detect the supported proxy backend from the session environment and available tools.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Unsupported`] with an actionable, secret-free detail when the
    /// session is headless/unknown or the backend tools are missing.
    pub fn detect_backend(&self, runner: &dyn ResolverRunner) -> Result<ProxyBackend, ProxyError> {
        let raw = self.current_desktop.as_deref().unwrap_or("").trim();
        if raw.is_empty() {
            return Err(ProxyError::Unsupported(
                "no desktop session detected (XDG_CURRENT_DESKTOP is unset); use local-proxy mode or configure http_proxy/https_proxy/no_proxy manually".to_string(),
            ));
        }
        let tokens: Vec<String> = raw
            .split([':', ';'])
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty())
            .collect();
        let is_gnome = tokens.iter().any(|token| {
            matches!(
                token.as_str(),
                "gnome" | "gnome-classic" | "gnome-xorg" | "ubuntu" | "unity"
            ) || token.starts_with("gnome-")
        });
        if is_gnome {
            if first_existing(runner, GSETTINGS_CANDIDATES).is_some() {
                return Ok(ProxyBackend::Gnome);
            }
            return Err(ProxyError::Unsupported(
                "GNOME session detected but gsettings is not installed; use local-proxy mode or install gsettings".to_string(),
            ));
        }
        let is_kde = tokens
            .iter()
            .any(|token| token == "kde" || token == "plasma" || token.starts_with("kde-"))
            || raw.to_ascii_lowercase().contains("plasma");
        if is_kde {
            if kde_tools(runner).is_some() {
                return Ok(ProxyBackend::Kde);
            }
            return Err(ProxyError::Unsupported(
                "KDE Plasma session detected but kwriteconfig/kreadconfig is not installed; use local-proxy mode or install KDE config tools".to_string(),
            ));
        }
        Err(ProxyError::Unsupported(format!(
            "unsupported or unrecognized desktop session `{}`; Linux system proxy supports runtime-detected GNOME (gsettings) and KDE Plasma (kioslaverc) only; use local-proxy mode or configure http_proxy/https_proxy/no_proxy manually",
            sanitize_text(raw, 80)
        )))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SavedProxyState {
    schema: u32,
    backend: String,
    host: String,
    port: u16,
    values: BTreeMap<String, String>,
}

fn gnome_key_name(schema: &str, key: &str) -> String {
    format!("{schema} {key}")
}

fn read_gnome_values(
    runner: &dyn ResolverRunner,
    gsettings: &str,
) -> Result<BTreeMap<String, String>, ProxyError> {
    let mut values = BTreeMap::new();
    for (schema, key) in GNOME_KEYS {
        let output = run(runner, gsettings, &["get", schema, key], None)?;
        values.insert(gnome_key_name(schema, key), sanitize_text(&output, 256));
    }
    Ok(values)
}

fn apply_gnome_values(
    runner: &dyn ResolverRunner,
    gsettings: &str,
    host: &str,
    port: u16,
) -> Result<(), ProxyError> {
    let port_text = port.to_string();
    let updates = [
        ("org.gnome.system.proxy", "mode", "manual".to_string()),
        ("org.gnome.system.proxy.http", "host", host.to_string()),
        ("org.gnome.system.proxy.http", "port", port_text.clone()),
        ("org.gnome.system.proxy.https", "host", host.to_string()),
        ("org.gnome.system.proxy.https", "port", port_text.clone()),
        ("org.gnome.system.proxy.socks", "host", host.to_string()),
        ("org.gnome.system.proxy.socks", "port", port_text),
    ];
    for (schema, key, value) in updates {
        let _ = run(runner, gsettings, &["set", schema, key, &value], None)?;
    }
    Ok(())
}

fn verify_gnome_readback(runner: &dyn ResolverRunner, gsettings: &str) -> Result<(), ProxyError> {
    let mode = run(
        runner,
        gsettings,
        &["get", "org.gnome.system.proxy", "mode"],
        None,
    )?;
    if !mode.to_ascii_lowercase().contains("manual") {
        return Err(ProxyError::Unsupported(format!(
            "gsettings readback mode is not manual: {}",
            sanitize_text(&mode, 120)
        )));
    }
    for schema in [
        "org.gnome.system.proxy.http",
        "org.gnome.system.proxy.https",
        "org.gnome.system.proxy.socks",
    ] {
        let host = run(runner, gsettings, &["get", schema, "host"], None)?;
        if !host.contains("127.0.0.1") && !host.contains("localhost") {
            return Err(ProxyError::Unsupported(format!(
                "gsettings readback host for {schema} is not local: {}",
                sanitize_text(&host, 120)
            )));
        }
    }
    Ok(())
}

fn restore_gnome_values(
    runner: &dyn ResolverRunner,
    gsettings: &str,
    values: &BTreeMap<String, String>,
) -> Result<(), ProxyError> {
    for (schema, key) in GNOME_KEYS {
        let name = gnome_key_name(schema, key);
        let value = values.get(&name).ok_or_else(|| {
            ProxyError::Conflict(format!("saved GNOME proxy value `{name}` is missing"))
        })?;
        let _ = run(runner, gsettings, &["set", schema, key, value], None)?;
    }
    Ok(())
}

fn read_kde_values(
    runner: &dyn ResolverRunner,
    read: &str,
) -> Result<BTreeMap<String, String>, ProxyError> {
    let mut values = BTreeMap::new();
    for key in KDE_KEYS {
        let output = run(
            runner,
            read,
            &["--file", KDE_FILE, "--group", KDE_GROUP, "--key", key],
            None,
        )?;
        values.insert((*key).to_string(), sanitize_text(&output, 256));
    }
    Ok(values)
}

fn kde_manual_values(host: &str, port: u16) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    values.insert("ProxyType".to_string(), "1".to_string());
    values.insert("httpProxy".to_string(), format!("http://{host}:{port}"));
    values.insert("httpsProxy".to_string(), format!("http://{host}:{port}"));
    values.insert("socksProxy".to_string(), format!("socks://{host}:{port}"));
    values
}

fn write_kde_values(
    runner: &dyn ResolverRunner,
    write: &str,
    values: &BTreeMap<String, String>,
) -> Result<(), ProxyError> {
    for (key, value) in values {
        let _ = run(
            runner,
            write,
            &[
                "--file",
                KDE_FILE,
                "--group",
                KDE_GROUP,
                "--key",
                key.as_str(),
                value.as_str(),
            ],
            None,
        )?;
    }
    Ok(())
}

fn verify_kde_readback(
    runner: &dyn ResolverRunner,
    read: &str,
    expected: &BTreeMap<String, String>,
) -> Result<(), ProxyError> {
    let actual = read_kde_values(runner, read)?;
    for key in KDE_KEYS {
        let want = expected.get(*key).map(String::as_str).unwrap_or_default();
        let got = actual.get(*key).map(String::as_str).unwrap_or_default();
        if got != want {
            return Err(ProxyError::Unsupported(format!(
                "kreadconfig readback mismatch for {key}: expected `{want}`, got `{got}`"
            )));
        }
    }
    Ok(())
}

/// Snapshot-backed Linux system proxy controller for one detected desktop backend.
pub struct LinuxSystemProxy<R = SystemResolverRunner> {
    runner: R,
    state_dir: PathBuf,
    session: DesktopSession,
    snapshot: Mutex<Option<SavedProxyState>>,
    active_backend: Mutex<Option<ProxyBackend>>,
}

impl LinuxSystemProxy<SystemResolverRunner> {
    /// Build a Linux system proxy controller using real commands and filesystem.
    #[must_use]
    pub fn new(state_dir: PathBuf, session: DesktopSession) -> Self {
        Self::with_runner(SystemResolverRunner, state_dir, session)
    }
}

impl<R: ResolverRunner> LinuxSystemProxy<R> {
    /// Build a controller with an injected runner.
    #[must_use]
    pub fn with_runner(runner: R, state_dir: PathBuf, session: DesktopSession) -> Self {
        Self {
            runner,
            state_dir,
            session,
            snapshot: Mutex::new(None),
            active_backend: Mutex::new(None),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join(PROXY_STATE_FILE)
    }

    fn write_state(&self, state: &SavedProxyState) -> Result<(), ProxyError> {
        let bytes = serde_json::to_vec(state).map_err(|error| {
            ProxyError::Unsupported(format!("cannot serialize proxy state: {error}"))
        })?;
        self.runner
            .write_atomic(&self.state_path(), &bytes, 0o600)
            .map_err(ProxyError::Io)
    }

    fn remove_state(&self) {
        let _ = self.runner.remove_file(&self.state_path());
    }

    fn load_state_from(&self, path: &Path) -> Result<Option<SavedProxyState>, ProxyError> {
        if !self.runner.exists(path) {
            return Ok(None);
        }
        let bytes = self.runner.read(path).map_err(ProxyError::Io)?;
        let state: SavedProxyState = serde_json::from_slice(&bytes)
            .map_err(|error| ProxyError::Conflict(format!("corrupt proxy state file: {error}")))?;
        Ok(Some(state))
    }

    fn restore_saved(&self, state: &SavedProxyState) -> Result<(), ProxyError> {
        if state.schema != PROXY_STATE_SCHEMA {
            return Err(ProxyError::Conflict(format!(
                "unsupported proxy state schema {}",
                state.schema
            )));
        }
        match ProxyBackend::from_state(&state.backend) {
            Some(ProxyBackend::Gnome) => {
                let gsettings =
                    first_existing(&self.runner, GSETTINGS_CANDIDATES).ok_or_else(|| {
                        ProxyError::Unsupported(
                            "cannot restore GNOME proxy snapshot: gsettings is not installed"
                                .to_string(),
                        )
                    })?;
                restore_gnome_values(&self.runner, &gsettings, &state.values)
            }
            Some(ProxyBackend::Kde) => {
                let (write, _) = kde_tools(&self.runner).ok_or_else(|| {
                    ProxyError::Unsupported(
                        "cannot restore KDE proxy snapshot: kwriteconfig is not installed"
                            .to_string(),
                    )
                })?;
                write_kde_values(&self.runner, &write, &state.values)
            }
            None => Err(ProxyError::Conflict(format!(
                "unknown proxy backend `{}`",
                state.backend
            ))),
        }
    }

    /// Whether a snapshot is currently held by this controller.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.snapshot
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(true)
    }

    /// The backend applied by the last successful enable, if any.
    #[must_use]
    pub fn active_backend(&self) -> Option<ProxyBackend> {
        self.active_backend.lock().ok().and_then(|guard| *guard)
    }

    /// Apply the local proxy endpoint to the runtime-detected desktop backend.
    ///
    /// # Errors
    ///
    /// Returns an error when detection fails, a snapshot cannot be read/written, or any
    /// apply/readback step fails; every partial change is rolled back before returning.
    pub fn enable(&mut self, host: &str, port: u16) -> Result<ProxyBackend, ProxyError> {
        let host = host.trim();
        if host.is_empty() || port < 1024 {
            return Err(ProxyError::Unsupported(
                "system proxy host and a non-privileged port (>= 1024) are required".to_string(),
            ));
        }
        if self.is_enabled() {
            if let Some(backend) = self.active_backend() {
                return Ok(backend);
            }
        }
        if let Some(stale) = self.load_state_from(&self.state_path())? {
            self.restore_saved(&stale)?;
            self.remove_state();
        }
        let backend = self.session.detect_backend(&self.runner)?;
        match backend {
            ProxyBackend::Gnome => {
                let gsettings =
                    first_existing(&self.runner, GSETTINGS_CANDIDATES).ok_or_else(|| {
                        ProxyError::Unsupported("gsettings is not installed".to_string())
                    })?;
                let saved_values = read_gnome_values(&self.runner, &gsettings)?;
                let saved_state = SavedProxyState {
                    schema: PROXY_STATE_SCHEMA,
                    backend: backend.as_str().to_string(),
                    host: host.to_string(),
                    port,
                    values: saved_values.clone(),
                };
                self.write_state(&saved_state)?;
                let failure = apply_gnome_values(&self.runner, &gsettings, host, port)
                    .and_then(|()| verify_gnome_readback(&self.runner, &gsettings));
                if let Err(error) = failure {
                    let _ = restore_gnome_values(&self.runner, &gsettings, &saved_values);
                    self.remove_state();
                    return Err(error);
                }
                self.commit(backend, saved_state);
                Ok(backend)
            }
            ProxyBackend::Kde => {
                let (write, read) = kde_tools(&self.runner).ok_or_else(|| {
                    ProxyError::Unsupported(
                        "KDE kwriteconfig/kreadconfig is not installed".to_string(),
                    )
                })?;
                let saved_values = read_kde_values(&self.runner, &read)?;
                let saved_state = SavedProxyState {
                    schema: PROXY_STATE_SCHEMA,
                    backend: backend.as_str().to_string(),
                    host: host.to_string(),
                    port,
                    values: saved_values.clone(),
                };
                let wanted = kde_manual_values(host, port);
                self.write_state(&saved_state)?;
                let failure = write_kde_values(&self.runner, &write, &wanted)
                    .and_then(|()| verify_kde_readback(&self.runner, &read, &wanted));
                if let Err(error) = failure {
                    let _ = write_kde_values(&self.runner, &write, &saved_values);
                    self.remove_state();
                    return Err(error);
                }
                self.commit(backend, saved_state);
                Ok(backend)
            }
        }
    }

    fn commit(&self, backend: ProxyBackend, state: SavedProxyState) {
        if let Ok(mut guard) = self.snapshot.lock() {
            *guard = Some(state);
        }
        if let Ok(mut guard) = self.active_backend.lock() {
            *guard = Some(backend);
        }
    }

    /// Restore the saved snapshot and clear the active state.
    ///
    /// # Errors
    ///
    /// Returns an error when restore fails; the snapshot is kept for retry and inspection.
    pub fn disable(&mut self) -> Result<(), ProxyError> {
        let state = match self.load_state_from(&self.state_path())? {
            Some(state) => state,
            None => {
                if let Ok(mut guard) = self.snapshot.lock() {
                    *guard = None;
                }
                if let Ok(mut guard) = self.active_backend.lock() {
                    *guard = None;
                }
                return Ok(());
            }
        };
        self.restore_saved(&state)?;
        self.remove_state();
        if let Ok(mut guard) = self.snapshot.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.active_backend.lock() {
            *guard = None;
        }
        Ok(())
    }
}

/// Restore a stale Linux system-proxy snapshot left by a crashed daemon.
///
/// # Errors
///
/// Returns an error when the saved snapshot cannot be read or restored; it is kept.
pub fn recover_stale<R: ResolverRunner>(runner: &R, state_dir: &Path) -> Result<bool, ProxyError> {
    let state_path = state_dir.join(PROXY_STATE_FILE);
    if !runner.exists(&state_path) {
        return Ok(false);
    }
    let bytes = runner.read(&state_path).map_err(ProxyError::Io)?;
    let state: SavedProxyState = serde_json::from_slice(&bytes)
        .map_err(|error| ProxyError::Conflict(format!("corrupt proxy state file: {error}")))?;
    let controller =
        LinuxSystemProxy::with_runner(runner, state_dir.to_path_buf(), DesktopSession::default());
    controller.restore_saved(&state)?;
    let _ = runner.remove_file(&state_path);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    type RecordedCommand = (String, Vec<String>, Option<String>);

    #[derive(Default)]
    struct FakeState {
        programs: Vec<String>,
        values: BTreeMap<String, String>,
        commands: Vec<RecordedCommand>,
        fail_key: Option<String>,
    }

    #[derive(Default)]
    struct FakeRunner {
        state: Mutex<FakeState>,
    }

    impl FakeRunner {
        fn with_programs(programs: &[&str]) -> Self {
            let runner = Self::default();
            runner.state.lock().unwrap().programs = programs
                .iter()
                .map(|program| (*program).to_string())
                .collect();
            runner
        }

        fn set_value(&self, key: &str, value: &str) {
            self.state
                .lock()
                .unwrap()
                .values
                .insert(key.to_string(), value.to_string());
        }

        fn value(&self, key: &str) -> Option<String> {
            self.state.lock().unwrap().values.get(key).cloned()
        }

        fn commands(&self) -> Vec<RecordedCommand> {
            self.state.lock().unwrap().commands.clone()
        }

        fn fail_when_key(&self, key: &str) {
            self.state.lock().unwrap().fail_key = Some(key.to_string());
        }
    }

    impl ResolverRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
            let mut state = self.state.lock().unwrap();
            state.commands.push((
                program.to_string(),
                args.to_vec(),
                stdin.map(str::to_string),
            ));
            let base = program.rsplit('/').next().unwrap_or(program);
            if let Some(fail) = state.fail_key.clone() {
                if args.iter().any(|arg| arg.contains(&fail)) {
                    state.fail_key = None;
                    return Err(io::Error::other("injected failure"));
                }
            }
            match base {
                "gsettings" => {
                    if args.len() >= 3 && args[0] == "get" {
                        let key = format!("{} {}", args[1], args[2]);
                        return Ok(state
                            .values
                            .get(&key)
                            .cloned()
                            .unwrap_or_else(|| "'none'".to_string()));
                    }
                    if args.len() >= 4 && args[0] == "set" {
                        let key = format!("{} {}", args[1], args[2]);
                        state.values.insert(key, args[3].clone());
                        return Ok(String::new());
                    }
                    Err(io::Error::other("unexpected gsettings command"))
                }
                "kwriteconfig6" | "kwriteconfig5" => {
                    let key = args
                        .windows(2)
                        .find(|pair| pair[0] == "--key")
                        .map(|pair| pair[1].clone())
                        .ok_or_else(|| io::Error::other("missing --key"))?;
                    let value = args
                        .last()
                        .cloned()
                        .ok_or_else(|| io::Error::other("missing value"))?;
                    state.values.insert(format!("kde:{key}"), value);
                    Ok(String::new())
                }
                "kreadconfig6" | "kreadconfig5" => {
                    let key = args
                        .windows(2)
                        .find(|pair| pair[0] == "--key")
                        .map(|pair| pair[1].clone())
                        .ok_or_else(|| io::Error::other("missing --key"))?;
                    Ok(state
                        .values
                        .get(&format!("kde:{key}"))
                        .cloned()
                        .unwrap_or_default())
                }
                other => Err(io::Error::other(format!("unexpected command {other}"))),
            }
        }

        fn exists(&self, path: &Path) -> bool {
            let state = self.state.lock().unwrap();
            let path = path.to_string_lossy();
            state
                .programs
                .iter()
                .any(|program| program == path.as_ref())
                || state.values.contains_key(&format!("file:{path}"))
        }

        fn is_symlink(&self, path: &Path) -> bool {
            self.value(&format!("file:{}", path.to_string_lossy()))
                .as_deref()
                == Some("symlink")
        }

        fn mode(&self, path: &Path) -> io::Result<Option<u32>> {
            self.value(&format!("mode:{}", path.to_string_lossy()))
                .and_then(|value| value.parse().ok())
                .map(Some)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        }

        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            self.value(&format!("file:{}", path.to_string_lossy()))
                .map(String::into_bytes)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        }

        fn write_atomic(&self, path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            let key = format!("file:{}", path.to_string_lossy());
            state
                .values
                .insert(key, String::from_utf8_lossy(bytes).into_owned());
            state
                .values
                .insert(format!("mode:{}", path.to_string_lossy()), mode.to_string());
            Ok(())
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            state
                .values
                .remove(&format!("file:{}", path.to_string_lossy()))
                .map(|_| ())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        }
    }

    impl LinuxSystemProxy<FakeRunner> {
        fn value(&self, key: &str) -> Option<String> {
            self.runner.value(key)
        }

        fn exists(&self, path: &Path) -> bool {
            self.runner.exists(path)
        }

        fn commands(&self) -> Vec<RecordedCommand> {
            self.runner.commands()
        }
    }

    fn state_dir() -> PathBuf {
        PathBuf::from("/var/lib/ordonnanz")
    }

    fn gnome_session() -> DesktopSession {
        DesktopSession {
            current_desktop: Some("ubuntu:GNOME".to_string()),
        }
    }

    fn kde_session() -> DesktopSession {
        DesktopSession {
            current_desktop: Some("KDE".to_string()),
        }
    }

    #[test]
    fn detection_recognizes_gnome_and_kde_and_rejects_unsupported_sessions() {
        let gnome = FakeRunner::with_programs(&["/usr/bin/gsettings"]);
        assert_eq!(
            gnome_session().detect_backend(&gnome).expect("GNOME"),
            ProxyBackend::Gnome
        );
        let kde = FakeRunner::with_programs(&["/usr/bin/kwriteconfig6", "/usr/bin/kreadconfig6"]);
        assert_eq!(
            kde_session().detect_backend(&kde).expect("KDE"),
            ProxyBackend::Kde
        );
        let xfce = FakeRunner::with_programs(&["/usr/bin/gsettings"]);
        let unsupported = DesktopSession {
            current_desktop: Some("XFCE".to_string()),
        };
        let error = unsupported
            .detect_backend(&xfce)
            .expect_err("XFCE unsupported");
        assert!(error.to_string().contains("GNOME"));
        assert!(error.to_string().contains("local-proxy"));
        let headless = DesktopSession::default();
        assert!(headless.detect_backend(&gnome).is_err());
        let gnome_without_tool = FakeRunner::default();
        assert!(gnome_session().detect_backend(&gnome_without_tool).is_err());
        let kde_without_tool = FakeRunner::default();
        assert!(kde_session().detect_backend(&kde_without_tool).is_err());
    }

    #[test]
    fn gnome_apply_snapshots_reads_back_and_restores_without_touching_ignore_hosts() {
        let runner = FakeRunner::with_programs(&["/usr/bin/gsettings"]);
        runner.set_value("org.gnome.system.proxy mode", "'auto'");
        runner.set_value("org.gnome.system.proxy.http host", "'old.example'");
        runner.set_value("org.gnome.system.proxy.http port", "uint32 3128");
        runner.set_value("org.gnome.system.proxy.https host", "''");
        runner.set_value("org.gnome.system.proxy.https port", "uint32 0");
        runner.set_value("org.gnome.system.proxy.socks host", "''");
        runner.set_value("org.gnome.system.proxy.socks port", "uint32 0");
        runner.set_value(
            "org.gnome.system.proxy ignore-hosts",
            "['localhost', '*.internal']",
        );
        let mut proxy = LinuxSystemProxy::with_runner(runner, state_dir(), gnome_session());
        assert_eq!(
            proxy.enable("127.0.0.1", 2090).expect("enable"),
            ProxyBackend::Gnome
        );
        assert!(proxy.is_enabled());
        assert_eq!(
            proxy.value("org.gnome.system.proxy mode").as_deref(),
            Some("manual")
        );
        assert_eq!(
            proxy.value("org.gnome.system.proxy.http port").as_deref(),
            Some("2090")
        );
        assert_eq!(
            proxy
                .value("org.gnome.system.proxy ignore-hosts")
                .as_deref(),
            Some("['localhost', '*.internal']")
        );
        assert!(
            !proxy
                .commands()
                .iter()
                .any(|(_, args, _)| args.iter().any(|arg| arg.contains("ignore-hosts")))
        );
        proxy.disable().expect("disable");
        assert!(!proxy.is_enabled());
        assert_eq!(
            proxy.value("org.gnome.system.proxy mode").as_deref(),
            Some("'auto'")
        );
        assert_eq!(
            proxy.value("org.gnome.system.proxy.http port").as_deref(),
            Some("uint32 3128")
        );
        assert!(!proxy.exists(&state_dir().join(PROXY_STATE_FILE)));
        let snapshot = proxy.value(&format!(
            "file:{}",
            state_dir().join(PROXY_STATE_FILE).to_string_lossy()
        ));
        assert!(snapshot.is_none());
    }

    #[test]
    fn gnome_partial_failure_rolls_back_and_removes_snapshot() {
        let runner = FakeRunner::with_programs(&["/usr/bin/gsettings"]);
        runner.set_value("org.gnome.system.proxy mode", "'none'");
        runner.set_value("org.gnome.system.proxy.http port", "uint32 0");
        runner.fail_when_key("org.gnome.system.proxy.https");
        let mut proxy = LinuxSystemProxy::with_runner(runner, state_dir(), gnome_session());
        let error = proxy
            .enable("127.0.0.1", 2090)
            .expect_err("injected failure");
        assert!(error.to_string().contains("https") || error.to_string().contains("injected"));
        assert!(!proxy.is_enabled());
        assert_eq!(
            proxy.value("org.gnome.system.proxy mode").as_deref(),
            Some("'none'")
        );
        assert!(!proxy.exists(&state_dir().join(PROXY_STATE_FILE)));
    }

    #[test]
    fn kde_apply_snapshots_reads_back_and_restores_kioslaverc_values() {
        let runner =
            FakeRunner::with_programs(&["/usr/bin/kwriteconfig6", "/usr/bin/kreadconfig6"]);
        runner.set_value("kde:ProxyType", "0");
        runner.set_value("kde:httpProxy", "");
        runner.set_value("kde:httpsProxy", "");
        runner.set_value("kde:socksProxy", "");
        let mut proxy = LinuxSystemProxy::with_runner(runner, state_dir(), kde_session());
        assert_eq!(
            proxy.enable("127.0.0.1", 2090).expect("enable"),
            ProxyBackend::Kde
        );
        assert_eq!(proxy.value("kde:ProxyType").as_deref(), Some("1"));
        assert_eq!(
            proxy.value("kde:httpProxy").as_deref(),
            Some("http://127.0.0.1:2090")
        );
        assert_eq!(
            proxy.value("kde:httpsProxy").as_deref(),
            Some("http://127.0.0.1:2090")
        );
        assert_eq!(
            proxy.value("kde:socksProxy").as_deref(),
            Some("socks://127.0.0.1:2090")
        );
        let snapshot_text = proxy
            .value(&format!(
                "file:{}",
                state_dir().join(PROXY_STATE_FILE).to_string_lossy()
            ))
            .expect("snapshot");
        assert!(snapshot_text.contains("\"schema\":1"));
        assert!(snapshot_text.contains("\"backend\":\"kde\""));
        assert!(!snapshot_text.to_ascii_lowercase().contains("password"));
        proxy.disable().expect("disable");
        assert_eq!(proxy.value("kde:ProxyType").as_deref(), Some("0"));
        assert_eq!(proxy.value("kde:httpProxy").as_deref(), Some(""));
    }

    #[test]
    fn kde_readback_mismatch_rolls_back() {
        let runner =
            FakeRunner::with_programs(&["/usr/bin/kwriteconfig6", "/usr/bin/kreadconfig6"]);
        runner.set_value("kde:ProxyType", "0");
        runner.fail_when_key("ProxyType");
        let mut proxy = LinuxSystemProxy::with_runner(runner, state_dir(), kde_session());
        assert!(proxy.enable("127.0.0.1", 2090).is_err());
        assert_eq!(proxy.value("kde:ProxyType").as_deref(), Some("0"));
        assert!(!proxy.exists(&state_dir().join(PROXY_STATE_FILE)));
    }

    #[test]
    fn invalid_endpoint_is_refused_without_commands() {
        let runner = FakeRunner::with_programs(&["/usr/bin/gsettings"]);
        let mut proxy = LinuxSystemProxy::with_runner(runner, state_dir(), gnome_session());
        assert!(proxy.enable("", 2090).is_err());
        assert!(proxy.enable("127.0.0.1", 80).is_err());
        assert!(proxy.commands().is_empty());
    }

    #[test]
    fn stale_proxy_snapshot_is_recovered_on_next_start() {
        let runner = FakeRunner::with_programs(&["/usr/bin/gsettings"]);
        runner.set_value("org.gnome.system.proxy mode", "'auto'");
        runner.set_value("org.gnome.system.proxy.http port", "uint32 3128");
        {
            let mut proxy = LinuxSystemProxy::with_runner(&runner, state_dir(), gnome_session());
            assert_eq!(
                proxy.enable("127.0.0.1", 2090).expect("enable"),
                ProxyBackend::Gnome
            );
        }
        assert_eq!(
            runner.value("org.gnome.system.proxy mode").as_deref(),
            Some("manual")
        );
        assert!(recover_stale(&runner, &state_dir()).expect("recover"));
        assert_eq!(
            runner.value("org.gnome.system.proxy mode").as_deref(),
            Some("'auto'")
        );
        assert_eq!(
            runner.value("org.gnome.system.proxy.http port").as_deref(),
            Some("uint32 3128")
        );
        assert!(!runner.exists(&state_dir().join(PROXY_STATE_FILE)));
        assert!(!recover_stale(&runner, &state_dir()).expect("no stale state"));
    }
}
