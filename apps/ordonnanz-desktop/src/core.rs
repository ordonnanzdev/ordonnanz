//! App-managed core (`ordonnanzd`) lifecycle for the desktop host.
//!
//! Invariants: the host only attaches to a running daemon or starts the bundled sibling
//! `ordonnanzd serve`; it never signals a process unless the pid record it wrote still
//! matches that executable. When `window.keep_core_running_in_background` is enabled,
//! quitting the desktop app leaves the managed core running so the next launch can read
//! live status, traffic, logs and settings from the same process. Otherwise the host
//! performs a safe close: it records whether a profile was active, forces the tunnel down
//! (restoring the OS system-proxy snapshot), and terminates the managed core with SIGTERM
//! so the daemon finishes its own cleanup. On the next launch the host reconnects the
//! remembered profile only when `window.auto_reconnect` is enabled and the core was not
//! kept in the background.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ordonnanz_control::daemon::{StatusResponse, WindowSettings};
use ordonnanz_ipc::parent_watch::{DETACH_ACK, DETACH_REQUEST, LEGACY_KEEP};
use serde::{Deserialize, Serialize};

use crate::bridge::{DesktopBridge, control_socket_from_env};

const PID_FILE_NAME: &str = "core.pid";
const RECONNECT_FILE_NAME: &str = "core.reconnect.json";
const DAEMON_NAME: &str = "ordonnanzd";
const DEFAULT_PROBE_DNS: &str = "1.1.1.1:53";
const DEFAULT_PROBE_STUN: &str = "74.125.250.129:19302";
const DEFAULT_PROBE_CANARY: &str = "45.79.112.203:4242";
const DEFAULT_CANARY_DOMAIN: &str = "example.com";
const DEFAULT_PROBE_TIMEOUT_SECS: &str = "15";
const PROBE_ARGS: [(&str, &str); 5] = [
    ("--probe-dns", DEFAULT_PROBE_DNS),
    ("--probe-stun", DEFAULT_PROBE_STUN),
    ("--probe-canary", DEFAULT_PROBE_CANARY),
    ("--canary-domain", DEFAULT_CANARY_DOMAIN),
    ("--probe-timeout-secs", DEFAULT_PROBE_TIMEOUT_SECS),
];

fn probe_config_fingerprint() -> String {
    PROBE_ARGS
        .iter()
        .map(|(flag, value)| format!("{flag}={value}"))
        .collect::<Vec<_>>()
        .join("\n")
}
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const TERMINATE_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const DETACH_TIMEOUT: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod startup_watch {
    use std::time::{Duration, Instant};

    use ordonnanz_control::daemon::StatusResponse;

    pub(super) const STARTUP_WATCH_INTERVAL: Duration = Duration::from_secs(2);
    const ROUTES_STUCK_BASE_GRACE: Duration = Duration::from_secs(30);
    const ROUTES_BYPASS_PREFIX_GRACE: Duration = Duration::from_secs(2);
    const MAX_WATCHED_BYPASS_PREFIXES: usize = 128;
    const AUTO_RECOVERY_WINDOW: Duration = Duration::from_secs(600);
    const MAX_AUTO_RECOVERIES: usize = 2;

    fn routes_startup_grace(bypass_prefixes: usize) -> Duration {
        let prefixes =
            u32::try_from(bypass_prefixes.min(MAX_WATCHED_BYPASS_PREFIXES)).unwrap_or(128);
        ROUTES_STUCK_BASE_GRACE + ROUTES_BYPASS_PREFIX_GRACE.saturating_mul(prefixes)
    }

    pub(super) struct StuckRoutesWatch {
        seen: Option<(Option<String>, Option<i64>, String)>,
        since: Instant,
        grace: Duration,
        recoveries: Vec<Instant>,
    }

    impl StuckRoutesWatch {
        pub(super) fn new() -> Self {
            Self {
                seen: None,
                since: Instant::now(),
                grace: ROUTES_STUCK_BASE_GRACE,
                recoveries: Vec::new(),
            }
        }

        pub(super) fn evaluate(
            &mut self,
            status: &StatusResponse,
            bypass_prefixes: usize,
            now: Instant,
        ) -> Option<String> {
            if status.state != "starting" || status.startup_stage.as_deref() != Some("routes") {
                self.seen = None;
                return None;
            }
            let signature = (
                status.profile.clone(),
                status.since,
                status.startup_stage.clone().unwrap_or_default(),
            );
            if self.seen.as_ref() != Some(&signature) {
                self.seen = Some(signature);
                self.since = now;
                self.grace = routes_startup_grace(bypass_prefixes);
                return None;
            }
            if now.saturating_duration_since(self.since) < self.grace {
                return None;
            }
            self.recoveries
                .retain(|at| now.saturating_duration_since(*at) < AUTO_RECOVERY_WINDOW);
            if self.recoveries.len() >= MAX_AUTO_RECOVERIES {
                return None;
            }
            let profile = status
                .profile
                .clone()
                .or_else(|| status.last_profile.clone())
                .filter(|name| !name.is_empty())?;
            self.recoveries.push(now);
            self.seen = None;
            Some(profile)
        }
    }
}

/// Result of ensuring the core daemon is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreStart {
    /// Attached to an already running daemon; `pid` is set when this app manages it.
    Attached {
        /// Process id recorded by this app, or `None` for an externally managed daemon.
        pid: Option<u32>,
    },
    /// Started a new daemon beside the desktop host.
    Spawned {
        /// Process id of the started daemon.
        pid: u32,
    },
    /// No daemon was running and one could not be started.
    Unavailable(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PidRecord {
    pid: u32,
    binary: String,
    socket: String,
    /// Probe configuration read by earlier desktop builds when attaching to this core.
    #[serde(default)]
    probe_config: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReconnectRecord {
    profile: String,
    socket: String,
}

struct ManagedCore {
    pid: u32,
    binary: PathBuf,
}

struct CoreState {
    child: Option<Child>,
    managed: Option<ManagedCore>,
}

/// Supervises the core daemon that backs the desktop UI.
pub struct CoreSupervisor {
    socket: PathBuf,
    binary: Option<PathBuf>,
    pid_file: PathBuf,
    reconnect_file: PathBuf,
    state: Mutex<CoreState>,
}

impl CoreSupervisor {
    /// Resolve the socket and bundled daemon path from the process environment.
    pub fn from_env() -> Self {
        let socket = control_socket_from_env();
        Self::new(socket, daemon_binary_from_sibling())
    }

    /// Build a supervisor for an explicit socket and optional daemon binary.
    pub fn new(socket: PathBuf, binary: Option<PathBuf>) -> Self {
        let record_dir = supervisor_record_dir(&socket);
        let pid_file = record_dir.join(PID_FILE_NAME);
        let reconnect_file = record_dir.join(RECONNECT_FILE_NAME);
        Self {
            socket,
            binary,
            pid_file,
            reconnect_file,
            state: Mutex::new(CoreState {
                child: None,
                managed: None,
            }),
        }
    }

    /// Attach to a running core or spawn the daemon when the socket is unavailable.
    pub fn ensure(&self) -> CoreStart {
        let ready = daemon_ready(&self.socket);
        #[cfg(target_os = "macos")]
        let ready = if !ready && self.read_pid_record().is_some() {
            // The desktop and the menu bar agent may arrive while the existing
            // core is reopening its listener. Preserve its ownership record.
            let deadline = Instant::now() + STARTUP_TIMEOUT;
            loop {
                if daemon_ready(&self.socket) {
                    break true;
                }
                if Instant::now() >= deadline {
                    if self.read_pid_record().is_some() {
                        return CoreStart::Unavailable(
                            "Background core is still running but not answering. Retry or use Emergency recovery.".into(),
                        );
                    }
                    break false;
                }
                std::thread::sleep(POLL_INTERVAL);
            }
        } else {
            ready
        };
        if ready {
            let record = self.read_pid_record();
            if let Some(record) = record {
                let pid = record.pid;
                if let Ok(mut state) = self.state.lock() {
                    state.managed = Some(ManagedCore {
                        pid,
                        binary: PathBuf::from(record.binary),
                    });
                }
                // Reopening the app leaves the live daemon in charge. Probe defaults
                // apply the next time a daemon starts.
                return CoreStart::Attached { pid: Some(pid) };
            }
            return CoreStart::Attached { pid: None };
        }
        let _ = fs::remove_file(&self.pid_file);
        let Some(binary) = self.binary.clone() else {
            return CoreStart::Unavailable("cannot locate the ordonnanzd core binary".to_string());
        };
        if !binary.is_file() {
            return CoreStart::Unavailable(format!(
                "ordonnanzd core binary not found at {}",
                binary.display()
            ));
        }
        #[cfg(not(windows))]
        if let Some(parent) = self.socket.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(error) = fs::create_dir_all(parent) {
                    return CoreStart::Unavailable(format!(
                        "cannot create control socket directory: {error}"
                    ));
                }
            }
        }
        if let Some(parent) = self.pid_file.parent() {
            if let Err(error) = fs::create_dir_all(parent) {
                return CoreStart::Unavailable(format!(
                    "cannot create daemon record directory: {error}"
                ));
            }
        }
        let mut command = Command::new(&binary);
        ordonnanz_platform::windows::hide_console_window(&mut command);
        command
            .arg("serve")
            .arg("--socket")
            .arg(&self.socket)
            .arg("--watch-stdin");
        #[cfg(target_os = "linux")]
        command
            .arg("--helper-socket")
            .arg("/run/ordonnanz/helper.sock");
        #[cfg(target_os = "macos")]
        command
            .arg("--helper-socket")
            .arg(crate::macos_tun::helper_socket_path(&self.socket));
        #[cfg(target_os = "windows")]
        command
            .arg("--helper-socket")
            .arg(r"\\.\pipe\ordonnanz-helper");
        for (flag, value) in PROBE_ARGS {
            command.arg(flag).arg(value);
        }
        #[cfg(target_os = "macos")]
        if let Some(ne_socket) = crate::bridge::ne_socket_from_env() {
            command.arg("--ne-socket").arg(ne_socket);
        } else {
            command
                .arg("--ne-mach-service")
                .arg(crate::bridge::NE_MACH_SERVICE);
        }
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(error) => {
                return CoreStart::Unavailable(format!(
                    "cannot start {}: {error}",
                    binary.display()
                ));
            }
        };
        let pid = child.id();
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if daemon_ready(&self.socket) {
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    return CoreStart::Unavailable(format!(
                        "ordonnanzd exited before the control socket opened ({status})"
                    ));
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return CoreStart::Unavailable(format!(
                        "cannot monitor ordonnanzd startup: {error}"
                    ));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return CoreStart::Unavailable(
                    "timed out waiting for the ordonnanzd control socket".to_string(),
                );
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        if let Err(error) = self.write_pid_record(pid, &binary) {
            let _ = child.kill();
            let _ = child.wait();
            return CoreStart::Unavailable(format!("cannot record the ordonnanzd pid: {error}"));
        }
        match self.state.lock() {
            Ok(mut state) => {
                state.child = Some(child);
                state.managed = Some(ManagedCore { pid, binary });
                CoreStart::Spawned { pid }
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&self.pid_file);
                CoreStart::Unavailable("core supervisor state is unavailable".to_string())
            }
        }
    }

    /// Ensure there is a control endpoint before attempting a forced stop.
    pub fn prepare_recovery(&self) -> Result<(), &'static str> {
        self.clear_reconnect_record();
        if daemon_ready(&self.socket) {
            return Ok(());
        }
        self.restart_for_recovery()
    }

    /// Restart the child this host owns after a bounded recovery request fails to answer.
    pub(crate) fn restart_for_recovery(&self) -> Result<(), &'static str> {
        {
            let mut state = self.state.lock().map_err(|_| "Core state unavailable")?;
            if let Some(child) = state.child.as_mut() {
                // EOF requests graceful shutdown. Retain the process handle so the
                // fallback cannot signal a different process that reused its PID.
                drop(child.stdin.take());
                if !wait_for_core_exit(child)? {
                    child.kill().map_err(|_| "Cannot stop the app's core")?;
                    if !wait_for_core_exit(child)? {
                        return Err("The app's core did not exit. Retry recovery.");
                    }
                }
            } else if let Some(managed) = state.managed.as_ref() {
                terminate_pid(managed.pid, &managed.binary);
                let deadline = Instant::now() + TERMINATE_TIMEOUT;
                while process_matches(managed.pid, &managed.binary) {
                    if Instant::now() >= deadline {
                        return Err("The app's core did not exit. Retry recovery.");
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
            } else {
                return Err(
                    "Restart the external core or reopen the app if it was left running in the background, then retry recovery.",
                );
            }
        }
        let _ = fs::remove_file(&self.pid_file);
        if !daemon_ready(&self.socket) {
            let _ = fs::remove_file(&self.socket);
        }
        match self.ensure() {
            CoreStart::Unavailable(_) => {
                Err("Core restart failed. Reopen the app and check network settings.")
            }
            _ => Ok(()),
        }
    }

    /// Whether the running core is app-managed and can be stopped for replacement.
    pub(crate) fn can_replace_core(&self) -> bool {
        if self
            .state
            .lock()
            .is_ok_and(|state| state.child.is_some() || state.managed.is_some())
        {
            return true;
        }
        self.read_pid_record().is_some() || !daemon_ready(&self.socket)
    }

    /// Stop the app-managed core before replacing its executables, without recording a reconnect.
    pub(crate) fn stop_managed_core_for_update(&self) -> Result<(), &'static str> {
        let mut state = self.state.lock().map_err(|_| "Core state unavailable")?;
        let child = state.child.take();
        let mut managed = state.managed.take();
        drop(state);
        if child.is_none() && managed.is_none() {
            if let Some(record) = self.read_pid_record() {
                managed = Some(ManagedCore {
                    pid: record.pid,
                    binary: PathBuf::from(record.binary),
                });
            }
        }
        if child.is_none() && managed.is_none() && daemon_ready(&self.socket) {
            return Err(
                "The running core is managed outside the app. Restart it with your service manager, then reopen the app.",
            );
        }
        if let Some(mut child) = child {
            terminate_child(&mut child);
        } else if let Some(managed) = managed {
            terminate_pid(managed.pid, &managed.binary);
            if process_matches(managed.pid, &managed.binary) {
                return Err("The old core did not exit. Retry the core update.");
            }
        }
        if daemon_ready(&self.socket) {
            return Err(
                "Another core is still answering on the control socket. Close it and retry.",
            );
        }
        let _ = fs::remove_file(&self.pid_file);
        let _ = fs::remove_file(&self.socket);
        self.clear_reconnect_record();
        Ok(())
    }

    /// Executable path of the bundled sibling core used for new starts.
    pub(crate) fn bundled_binary(&self) -> Option<&Path> {
        self.binary.as_deref()
    }

    /// Watch for a connection attempt that stalls while installing Windows tunnel state and
    /// restart the managed core to release its helper connection.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn spawn_startup_watchdog(self: &std::sync::Arc<Self>) {
        let supervisor = std::sync::Arc::clone(self);
        if let Err(error) = std::thread::Builder::new()
            .name("ordonnanz-startup-watchdog".to_string())
            .spawn(move || {
                let bridge = DesktopBridge::for_managed_core(supervisor.socket.clone());
                let mut watch = startup_watch::StuckRoutesWatch::new();
                loop {
                    std::thread::sleep(startup_watch::STARTUP_WATCH_INTERVAL);
                    let Ok(status) = bridge.status() else {
                        continue;
                    };
                    let bypass_prefixes = if status.state == "starting"
                        && status.startup_stage.as_deref() == Some("routes")
                    {
                        bridge
                            .settings()
                            .map(|response| {
                                response
                                    .settings
                                    .connection
                                    .windows_bypass_prefixes
                                    .len()
                            })
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    let Some(profile) =
                        watch.evaluate(&status, bypass_prefixes, Instant::now())
                    else {
                        continue;
                    };
                    eprintln!(
                        "ordonnanz-desktop: connection startup stalled in routes for profile `{profile}`; restarting the core automatically"
                    );
                    if let Err(error) = supervisor.restart_for_recovery() {
                        eprintln!("ordonnanz-desktop: automatic core restart failed: {error}");
                        continue;
                    }
                    if let Err(error) = bridge.up(Some(profile)) {
                        eprintln!(
                            "ordonnanz-desktop: automatic reconnect after core restart failed: {}",
                            error.message
                        );
                    }
                }
            })
        {
            eprintln!("ordonnanz-desktop: startup watchdog failed: {error}");
        }
    }

    /// Keep a managed tunnel in charge across a verified package transaction.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn install_connected(
        &self,
        package: &Path,
        version: &str,
        #[cfg(windows)] digest: &str,
    ) -> Result<(), &'static str> {
        self.run_connected_update(version, || {
            #[cfg(windows)]
            return crate::update_install::install_windows_live(package, version, digest);
            #[cfg(not(windows))]
            crate::update_install::install(package, version)
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn run_connected_update(
        &self,
        version: &str,
        install: impl FnOnce() -> Result<crate::update_install::Installation, &'static str>,
    ) -> Result<(), &'static str> {
        const REFUSED: &str = "The running core could not confirm a safe update.";
        let mut state = self.state.lock().map_err(|_| REFUSED)?;
        let child = state.child.as_mut().ok_or(REFUSED)?;
        if version.len() > 54 || semver::Version::parse(version).is_err() {
            return Err(REFUSED);
        }
        update_transition(child, "prepare").map_err(|_| REFUSED)?;
        let result = install().and_then(|installation| {
            update_transition(child, version).map_err(|_| REFUSED)?;
            installation.commit();
            Ok(())
        });
        if let Err(error) = result {
            let _ = update_transition(child, "abort");
            return Err(error);
        }
        confirm_core_detachment(child).map_err(|_| REFUSED)?;
        state.child.take();
        state.managed.take();
        self.clear_reconnect_record();
        Ok(())
    }

    /// Whether the settings document asks to keep the core running after the app quits.
    ///
    /// Bounded so a wedged daemon can never block the desktop host's exit path.
    pub fn keep_core_running_in_background(&self) -> bool {
        DesktopBridge::with_timeout(self.socket.clone(), CLOSE_TIMEOUT)
            .settings()
            .map(|response| response.settings.window.keep_core_running_in_background)
            .unwrap_or(false)
    }

    /// Detect a reopen after a safe close and reconnect the remembered profile when
    /// auto-reconnect is enabled and the core was not kept in the background.
    pub fn auto_reconnect_after_reopen(&self, alerts: crate::notifications::Alerts) {
        if !daemon_ready(&self.socket) {
            return;
        }
        let Some(settings) = self.window_settings() else {
            return;
        };
        let status = DesktopBridge::with_timeout(self.socket.clone(), CLOSE_TIMEOUT)
            .status()
            .ok();
        if status.is_none() {
            return;
        }
        let pending = self.take_reconnect_record().map(|record| record.profile);
        let Some(profile) = reconnect_profile_on_reopen(pending, &settings, status.as_ref()) else {
            return;
        };
        let socket = self.socket.clone();
        let _ = std::thread::Builder::new()
            .name("ordonnanz-auto-reconnect".to_string())
            .spawn(move || {
                let bridge = DesktopBridge::for_managed_core(socket);
                alerts.reopening(bridge.up(Some(profile)).is_ok());
            });
    }

    /// Apply the exit policy: leave a managed core running or safely tear it down.
    pub fn finish(&self, keep_running: bool) {
        let (child, managed) = match self.state.lock() {
            Ok(mut state) => (state.child.take(), state.managed.take()),
            Err(_) => return,
        };
        if child.is_none() && managed.is_none() {
            return;
        }
        if keep_running {
            let mut child = child;
            if let Some(child) = child.as_mut() {
                if let Err(error) = keep_background_core(child) {
                    eprintln!(
                        "ordonnanz-desktop: cannot detach managed core into the background: {error}"
                    );
                }
            }
            drop(child);
            self.clear_reconnect_record();
            return;
        }
        let status = self.daemon_status();
        match reconnect_profile_while_connected(status.as_ref()) {
            Some(profile) => {
                if let Err(error) = self.write_reconnect_record(&profile) {
                    eprintln!("ordonnanz-desktop: cannot record reconnect profile: {error}");
                }
            }
            None => self.clear_reconnect_record(),
        }
        self.teardown_core(status.as_ref());
        if let Some(mut child) = child {
            terminate_child(&mut child);
        } else if let Some(managed) = managed {
            terminate_pid(managed.pid, &managed.binary);
        }
        let _ = fs::remove_file(&self.pid_file);
        if !daemon_ready(&self.socket) {
            let _ = fs::remove_file(&self.socket);
        }
    }

    fn read_pid_record(&self) -> Option<PidRecord> {
        let text = fs::read_to_string(&self.pid_file).ok()?;
        let record: PidRecord = serde_json::from_str(text.trim()).ok()?;
        if record.socket != self.socket.to_string_lossy() {
            return None;
        }
        if !process_matches(record.pid, Path::new(&record.binary)) {
            return None;
        }
        Some(record)
    }

    fn write_pid_record(&self, pid: u32, binary: &Path) -> std::io::Result<()> {
        let record = PidRecord {
            pid,
            binary: binary.to_string_lossy().into_owned(),
            socket: self.socket.to_string_lossy().into_owned(),
            probe_config: probe_config_fingerprint(),
        };
        write_private_json(&self.pid_file, &record)
    }

    fn daemon_status(&self) -> Option<StatusResponse> {
        if !daemon_ready(&self.socket) {
            return None;
        }
        DesktopBridge::with_timeout(self.socket.clone(), CLOSE_TIMEOUT)
            .status()
            .ok()
    }

    fn teardown_core(&self, status: Option<&StatusResponse>) {
        let needs_down = match status {
            Some(status) => status.state != "idle",
            None => daemon_ready(&self.socket),
        };
        if !needs_down {
            return;
        }
        let bridge = DesktopBridge::with_timeout(self.socket.clone(), CLOSE_TIMEOUT);
        let _ = bridge.down(true);
    }

    fn window_settings(&self) -> Option<WindowSettings> {
        DesktopBridge::with_timeout(self.socket.clone(), CLOSE_TIMEOUT)
            .settings()
            .ok()
            .map(|response| response.settings.window)
    }

    fn take_reconnect_record(&self) -> Option<ReconnectRecord> {
        let text = fs::read_to_string(&self.reconnect_file).ok()?;
        let _ = fs::remove_file(&self.reconnect_file);
        let record: ReconnectRecord = serde_json::from_str(text.trim()).ok()?;
        if record.socket != self.socket.to_string_lossy() || record.profile.is_empty() {
            return None;
        }
        Some(record)
    }

    fn write_reconnect_record(&self, profile: &str) -> std::io::Result<()> {
        let record = ReconnectRecord {
            profile: profile.to_string(),
            socket: self.socket.to_string_lossy().into_owned(),
        };
        write_private_json(&self.reconnect_file, &record)
    }

    fn clear_reconnect_record(&self) {
        let _ = fs::remove_file(&self.reconnect_file);
    }
}

fn wait_for_core_exit(child: &mut Child) -> Result<bool, &'static str> {
    let deadline = Instant::now() + TERMINATE_TIMEOUT;
    loop {
        if child
            .try_wait()
            .map_err(|_| "Cannot verify core exit")?
            .is_some()
        {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn update_transition(child: &mut Child, action: &str) -> io::Result<()> {
    let stdin = child.stdin.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
    writeln!(stdin, "update {action}")?;
    stdin.flush()?;
    let mut stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("ordonnanz-update-reply".into())
        .spawn(move || {
            let mut reply = [0; 3];
            let accepted = stdout.read_exact(&mut reply).is_ok() && reply == *b"ok\n";
            let _ = tx.send((stdout, accepted));
        })?;
    let (stdout, accepted) = rx
        .recv_timeout(Duration::from_secs(28))
        .map_err(|_| io::ErrorKind::TimedOut)?;
    child.stdout = Some(stdout);
    if accepted {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Confirm that a managed child accepted detachment, without closing its input on failure.
fn confirm_core_detachment(child: &mut Child) -> io::Result<()> {
    let stdin = child.stdin.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
    let mut stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("ordonnanz-detach-reply".into())
        .spawn(move || {
            let mut response = [0; DETACH_ACK.len()];
            let result = stdout.read_exact(&mut response).and_then(|()| {
                if &response == DETACH_ACK {
                    Ok(())
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                }
            });
            let _ = result_tx.send(result);
        })?;
    stdin.write_all(DETACH_REQUEST)?;
    stdin.flush()?;
    result_rx
        .recv_timeout(DETACH_TIMEOUT)
        .map_err(|_| io::ErrorKind::TimedOut)?
}

fn keep_background_core(child: &mut Child) -> io::Result<()> {
    if confirm_core_detachment(child).is_ok() {
        return Ok(());
    }
    // Older cores only accept the one-way command. Normal background exit can
    // fall back, while an update can require a confirmed detach before proceeding.
    let stdin = child.stdin.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
    stdin.write_all(LEGACY_KEEP)?;
    stdin.flush()
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let text = serde_json::to_string(value).map_err(std::io::Error::other)?;
    let temporary = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, path)
}

fn supervisor_record_dir(socket: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let _ = socket;
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .filter(|value| !value.is_empty())
                    .map(|home| PathBuf::from(home).join("AppData").join("Local"))
            })
            .unwrap_or_else(std::env::temp_dir);
        base.join("ordonnanz").join("run")
    }
    #[cfg(not(windows))]
    {
        socket
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
    }
}

fn reconnect_profile_while_connected(status: Option<&StatusResponse>) -> Option<String> {
    let status = status?;
    if status.state == "active" || status.state == "starting" {
        return status
            .profile
            .clone()
            .or_else(|| status.last_profile.clone())
            .filter(|profile| !profile.is_empty());
    }
    None
}

fn reconnect_profile_on_reopen(
    pending: Option<String>,
    settings: &WindowSettings,
    status: Option<&StatusResponse>,
) -> Option<String> {
    if settings.keep_core_running_in_background || !settings.auto_reconnect {
        return None;
    }
    if status.is_some_and(|s| matches!(s.state.as_str(), "active" | "starting" | "stopping")) {
        return None;
    }
    if let Some(profile) = pending.filter(|profile| !profile.is_empty()) {
        return Some(profile);
    }
    let status = status?;
    if status.state != "error" {
        return None;
    }
    let reason = status.last_exit_reason.as_deref()?;
    if !reason.contains("interrupted by a daemon restart")
        && !reason.contains("requires a new session after daemon restart")
    {
        return None;
    }
    status
        .profile
        .clone()
        .or_else(|| status.last_profile.clone())
        .filter(|profile| !profile.is_empty())
}

fn daemon_binary_from_sibling() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ORDONNANZ_DAEMON_BIN") {
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    let current = std::env::current_exe().ok()?;
    let directory = current.parent()?;
    let name = if cfg!(windows) {
        format!("{DAEMON_NAME}.exe")
    } else {
        DAEMON_NAME.to_string()
    };
    let binary = directory.join(name);
    #[cfg(windows)]
    if let Some(host) = verified_session_host(&binary) {
        return Some(host);
    }
    Some(binary)
}

// An immutable session image keeps the packet loop independent of transport upgrades.
// Only use a sibling that matches the exact installed daemon, including its signature.
#[cfg(any(windows, test))]
fn verified_session_host(binary: &Path) -> Option<PathBuf> {
    use sha2::{Digest as _, Sha256};

    let bytes = fs::read(binary).ok()?;
    let hash: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let host = binary.with_file_name(format!("ordonnanz-session-{hash}.exe"));
    if !host.symlink_metadata().ok()?.is_file() || fs::read(&host).ok()? != bytes {
        return None;
    }
    Some(host)
}

fn daemon_ready(socket: &Path) -> bool {
    ordonnanz_control::daemon::control_endpoint_available(socket)
}

fn process_matches(pid: u32, binary: &Path) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let mut command = Command::new("tasklist.exe");
        ordonnanz_platform::windows::hide_console_window(&mut command);
        let Ok(output) = command.args(["/FI", &filter, "/FO", "CSV", "/NH"]).output() else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let expected = binary
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or(DAEMON_NAME);
        let text = String::from_utf8_lossy(&output.stdout);
        let Some(line) = text.lines().find(|line| !line.trim().is_empty()) else {
            return false;
        };
        let actual = line
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches('"');
        actual.eq_ignore_ascii_case(expected)
    }
    #[cfg(not(windows))]
    {
        let Ok(output) = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
        else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let actual = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if actual.is_empty() {
            return false;
        }
        let expected = binary
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or(DAEMON_NAME);
        Path::new(&actual).file_name().and_then(OsStr::to_str) == Some(expected)
    }
}

fn signal_pid(pid: u32, signal: &str) {
    #[cfg(windows)]
    {
        let mut command = Command::new("taskkill.exe");
        ordonnanz_platform::windows::hide_console_window(&mut command);
        let _ = command
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = signal;
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill")
            .arg(signal)
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn terminate_child(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    #[cfg(windows)]
    {
        // Closing the watched stdin pipe makes the daemon run its graceful teardown first.
        let _ = child.stdin.take();
    }
    #[cfg(not(windows))]
    {
        let pid = child.id();
        signal_pid(pid, "-TERM");
    }
    let deadline = Instant::now() + TERMINATE_TIMEOUT;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) | Err(_) => std::thread::sleep(POLL_INTERVAL),
        }
    }
    #[cfg(windows)]
    {
        let _ = child.kill();
    }
    #[cfg(not(windows))]
    {
        let pid = child.id();
        signal_pid(pid, "-KILL");
    }
    let _ = child.wait();
}

fn terminate_pid(pid: u32, binary: &Path) {
    if !process_matches(pid, binary) {
        return;
    }
    #[cfg(windows)]
    {
        signal_pid(pid, "-KILL");
    }
    #[cfg(not(windows))]
    {
        signal_pid(pid, "-TERM");
        let deadline = Instant::now() + TERMINATE_TIMEOUT;
        while Instant::now() < deadline {
            if !process_matches(pid, binary) {
                return;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        if process_matches(pid, binary) {
            signal_pid(pid, "-KILL");
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    fn temp_socket(name: &str) -> (PathBuf, PathBuf) {
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-desktop-core-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("temp dir");
        let socket = directory.join("control.sock");
        (directory, socket)
    }

    fn spawn_orphan_sleeper() -> u32 {
        let output = Command::new("/bin/sh")
            .args(["-c", "/bin/sleep 30 >/dev/null 2>&1 & echo $!"])
            .output()
            .expect("spawn sleeper");
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u32>()
            .expect("sleeper pid")
    }

    #[test]
    fn attaches_to_a_running_socket_without_spawning() {
        let (directory, socket) = temp_socket("attach");
        let listener = UnixListener::bind(&socket).expect("bind socket");
        let supervisor =
            CoreSupervisor::new(socket.clone(), Some(directory.join("missing-ordonnanzd")));
        assert_eq!(supervisor.ensure(), CoreStart::Attached { pid: None });
        drop(listener);
        let missing = CoreSupervisor::new(
            directory.join("missing/control.sock"),
            Some(directory.join("missing-ordonnanzd")),
        );
        match missing.ensure() {
            CoreStart::Unavailable(message) => {
                assert!(message.contains("not found"), "{message}");
            }
            other => panic!("expected unavailable, got {other:?}"),
        }
        let _ = fs::remove_dir_all(directory);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reopen_waits_for_a_background_listener_and_reads_the_live_session() {
        let (directory, socket) = temp_socket("late");
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        supervisor
            .write_pid_record(child.id(), Path::new("/bin/sleep"))
            .unwrap();
        let listener = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            MockDaemon::start(
                &socket,
                StatusResponse {
                    state: "active".into(),
                    profile: Some("current".into()),
                    ..Default::default()
                },
                WindowSettings::default(),
            )
        });
        let attached = supervisor.ensure();
        let mock = listener.join().unwrap();
        let pid = child.id();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(attached, CoreStart::Attached { pid: Some(pid) });
        assert_eq!(
            supervisor.daemon_status().unwrap().profile.as_deref(),
            Some("current")
        );
        supervisor.write_reconnect_record("old").unwrap();
        supervisor.auto_reconnect_after_reopen(Default::default());
        assert!(!supervisor.reconnect_file.exists());
        assert!(
            !mock
                .requests()
                .iter()
                .any(|(request, _)| request.starts_with("POST"))
        );
        drop(mock);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn reconnecting_the_desktop_keeps_a_live_core_with_older_probe_defaults() {
        let (directory, socket) = temp_socket("old-core");
        let mock = MockDaemon::start(
            &socket,
            StatusResponse {
                state: "active".to_string(),
                profile: Some("work".to_string()),
                ..StatusResponse::default()
            },
            WindowSettings::default(),
        );
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        write_private_json(
            &supervisor.pid_file,
            &serde_json::json!({"pid": pid, "binary": "/bin/sleep", "socket": socket}),
        )
        .unwrap();

        let attached = supervisor.ensure();
        let alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        let requests = mock.requests();
        drop(mock);
        let _ = fs::remove_dir_all(directory);

        assert_eq!(attached, CoreStart::Attached { pid: Some(pid) });
        assert!(alive, "the running core was stopped on desktop relaunch");
        assert!(
            !requests
                .iter()
                .any(|(request, _)| request == "POST /v1/down")
        );
    }

    #[test]
    fn pid_record_requires_matching_socket_and_process_name() {
        let (directory, socket) = temp_socket("pid");
        let sleeper = spawn_orphan_sleeper();
        let binary = PathBuf::from("/bin/sleep");
        let supervisor = CoreSupervisor::new(socket, Some(binary.clone()));
        supervisor
            .write_pid_record(sleeper, &binary)
            .expect("write pid record");
        let record = supervisor.read_pid_record().expect("matching record");
        assert_eq!(record.pid, sleeper);
        assert_eq!(record.probe_config, probe_config_fingerprint());
        let legacy: PidRecord = serde_json::from_str(
            r#"{"pid": 1, "binary": "/bin/sleep", "socket": "/tmp/control.sock"}"#,
        )
        .expect("legacy pid record parses");
        assert!(legacy.probe_config.is_empty());
        assert_ne!(legacy.probe_config, probe_config_fingerprint());
        assert!(process_matches(sleeper, &binary));
        assert!(!process_matches(sleeper, Path::new("/bin/cat")));
        supervisor
            .write_pid_record(sleeper, Path::new("/bin/cat"))
            .expect("write mismatched record");
        assert!(
            supervisor.read_pid_record().is_none(),
            "mismatched executable must not be accepted"
        );
        supervisor
            .write_pid_record(sleeper, &binary)
            .expect("restore pid record");
        terminate_pid(sleeper, &binary);
        let deadline = Instant::now() + Duration::from_secs(2);
        while process_matches(sleeper, &binary) {
            assert!(Instant::now() < deadline, "sleeper did not exit");
            std::thread::sleep(POLL_INTERVAL);
        }
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn finish_stops_managed_core_unless_background_is_enabled() {
        let (directory, socket) = temp_socket("finish");
        let kept = spawn_orphan_sleeper();
        let binary = PathBuf::from("/bin/sleep");
        let supervisor = CoreSupervisor::new(socket.clone(), Some(binary.clone()));
        supervisor
            .write_pid_record(kept, &binary)
            .expect("write pid record");
        {
            let mut state = supervisor.state.lock().expect("state lock");
            state.managed = Some(ManagedCore {
                pid: kept,
                binary: binary.clone(),
            });
        }
        supervisor.finish(true);
        assert!(
            process_matches(kept, &binary),
            "keep_core_running_in_background must leave the managed core running"
        );
        terminate_pid(kept, &binary);
        let stopped = spawn_orphan_sleeper();
        supervisor
            .write_pid_record(stopped, &binary)
            .expect("write pid record");
        {
            let mut state = supervisor.state.lock().expect("state lock");
            state.managed = Some(ManagedCore {
                pid: stopped,
                binary,
            });
        }
        supervisor.finish(false);
        assert!(
            !process_matches(stopped, Path::new("/bin/sleep")),
            "normal exit must stop the managed core"
        );
        assert!(!supervisor.pid_file.exists());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn finish_with_background_keep_writes_keep_before_closing_stdin() {
        let (directory, socket) = temp_socket("keep-stdin");
        let supervisor = CoreSupervisor::new(socket, None);
        let child = Command::new("/bin/sh")
            .args([
                "-c",
                "IFS= read -r line; if [ \"$line\" = keep ]; then exec /bin/sleep 30; else exit 7; fi",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn detach probe");
        let pid = child.id();
        {
            let mut state = supervisor.state.lock().expect("state lock");
            state.child = Some(child);
        }
        supervisor.finish(true);
        let binary = PathBuf::from("/bin/sleep");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !process_matches(pid, &binary) {
            assert!(
                Instant::now() < deadline,
                "background keep must send keep on stdin so the daemon stays alive"
            );
            std::thread::sleep(POLL_INTERVAL);
        }
        terminate_pid(pid, &binary);
        let _ = fs::remove_dir_all(directory);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn connected_update_orders_prepare_abort_and_detachment() {
        for success in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let marker = directory.path().join("prepared");
            let supervisor = CoreSupervisor::new(directory.path().join("socket"), None);
            let child = Command::new("/bin/sh")
                .args([
                    "-ec",
                    r#"
                    read -r line
                    test "$line" = "update prepare"
                    touch "$1"
                    echo ok
                    read -r line
                    if test "$line" = "update abort"; then
                        echo ok
                        exit 0
                    fi
                    test "$line" = "update 1.2.3"
                    echo ok
                    read -r line
                    test "$line" = keep-and-ack
                    echo kept
                "#,
                    "update-test",
                ])
                .arg(&marker)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            supervisor.state.lock().unwrap().child = Some(child);
            let outcome = supervisor.run_connected_update("1.2.3", || {
                assert!(marker.is_file());
                if success {
                    Ok(crate::update_install::Installation::default())
                } else {
                    Err("canceled")
                }
            });
            assert_eq!(outcome.is_ok(), success);
            let mut state = supervisor.state.lock().unwrap();
            assert_eq!(state.child.is_none(), success);
            if let Some(mut child) = state.child.take() {
                assert!(child.wait().unwrap().success());
            }
        }
    }

    #[test]
    fn daemon_detach_confirms_the_reply_over_the_parent_pipe() {
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "IFS= read -r line; [ \"$line\" = keep-and-ack ] || exit 7; printf 'kept\n'; exec /bin/sleep 30",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let confirmed = confirm_core_detachment(&mut child);
        drop(child.stdin.take());
        let alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(confirmed.is_ok());
        assert!(alive);
    }

    #[test]
    fn unacknowledged_detach_preserves_the_pipe_for_a_legacy_exit() {
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'ready\n'; while IFS= read -r line; do [ \"$line\" != keep ] || exit 0; done; exit 7",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let result = keep_background_core(&mut child);
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        assert!(result.is_ok());
        assert!(status.success(), "legacy core did not receive keep");
    }

    #[test]
    fn ensure_spawns_core_with_watch_stdin() {
        use std::os::unix::fs::PermissionsExt as _;

        let (directory, socket) = temp_socket("spawn-args");
        let argv_log = directory.join("argv.txt");
        let script = directory.join("fake-ordonnanzd");
        let body = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 1\n",
            argv_log.display()
        );
        fs::write(&script, body).expect("write fake daemon");
        let mut permissions = fs::metadata(&script).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions).expect("chmod fake daemon");
        let supervisor = CoreSupervisor::new(socket, Some(script));
        match supervisor.ensure() {
            CoreStart::Unavailable(message) => {
                assert!(
                    message.contains("exited before the control socket opened"),
                    "{message}"
                );
            }
            other => panic!("expected unavailable from fake daemon, got {other:?}"),
        }
        let args = fs::read_to_string(&argv_log).expect("argv log");
        #[cfg(target_os = "macos")]
        {
            let flags: Vec<_> = args.lines().collect();
            if crate::bridge::ne_socket_from_env().is_some() {
                assert!(flags.contains(&"--ne-socket"));
                assert!(!flags.contains(&"--ne-mach-service"));
            } else {
                assert!(
                    flags
                        .windows(2)
                        .any(|pair| pair == ["--ne-mach-service", crate::bridge::NE_MACH_SERVICE])
                );
                assert!(!flags.contains(&"--ne-socket"));
            }
        }
        assert!(args.lines().any(|arg| arg == "--watch-stdin"), "{args}");
        assert!(args.lines().any(|arg| arg == "serve"), "{args}");
        for (flag, value) in [
            ("--probe-dns", DEFAULT_PROBE_DNS),
            ("--probe-stun", DEFAULT_PROBE_STUN),
            ("--probe-canary", DEFAULT_PROBE_CANARY),
            ("--canary-domain", DEFAULT_CANARY_DOMAIN),
            ("--probe-timeout-secs", DEFAULT_PROBE_TIMEOUT_SECS),
        ] {
            let lines: Vec<&str> = args.lines().collect();
            let Some(index) = lines.iter().position(|line| *line == flag) else {
                panic!("missing {flag} in daemon args: {args}");
            };
            assert_eq!(
                lines.get(index + 1).copied(),
                Some(value),
                "daemon {flag} must carry the probe default"
            );
        }
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn update_stop_terminates_only_the_managed_core_and_clears_its_record() {
        let (directory, socket) = temp_socket("ustop");
        let sleeper = spawn_orphan_sleeper();
        let binary = PathBuf::from("/bin/sleep");
        let supervisor =
            CoreSupervisor::new(socket.clone(), Some(directory.join("new-ordonnanzd")));
        assert!(supervisor.can_replace_core());
        supervisor
            .stop_managed_core_for_update()
            .expect("stopping without a running core is a no-op");
        supervisor
            .write_pid_record(sleeper, &binary)
            .expect("pid record");
        {
            let mut state = supervisor.state.lock().expect("state lock");
            state.managed = Some(ManagedCore {
                pid: sleeper,
                binary: binary.clone(),
            });
        }
        supervisor.write_reconnect_record("work").unwrap();
        assert!(supervisor.can_replace_core());
        supervisor
            .stop_managed_core_for_update()
            .expect("stop managed core");
        assert!(!process_matches(sleeper, &binary));
        assert!(!supervisor.pid_file.exists());
        assert!(!supervisor.reconnect_file.exists());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn update_stop_refuses_an_external_core_without_removing_its_socket() {
        let (directory, socket) = temp_socket("uext");
        let listener = UnixListener::bind(&socket).expect("bind socket");
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        assert!(!supervisor.can_replace_core());
        let error = supervisor
            .stop_managed_core_for_update()
            .expect_err("external core must be refused");
        assert!(error.contains("managed outside the app"), "{error}");
        assert!(socket.exists());
        drop(listener);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn finish_without_managed_core_leaves_external_daemons_alone() {
        let (directory, socket) = temp_socket("external");
        let listener = UnixListener::bind(&socket).expect("bind socket");
        let supervisor =
            CoreSupervisor::new(socket.clone(), Some(directory.join("missing-ordonnanzd")));
        assert_eq!(supervisor.ensure(), CoreStart::Attached { pid: None });
        supervisor.finish(false);
        assert!(socket.exists(), "external daemon socket must remain");
        drop(listener);
        let _ = fs::remove_dir_all(directory);
    }

    struct MockDaemonState {
        status: Mutex<StatusResponse>,
        settings: Mutex<WindowSettings>,
        requests: Mutex<Vec<(String, String)>>,
    }

    struct MockDaemon {
        state: Arc<MockDaemonState>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl MockDaemon {
        fn start(socket: &Path, status: StatusResponse, settings: WindowSettings) -> Self {
            let listener = UnixListener::bind(socket).expect("bind mock daemon");
            listener
                .set_nonblocking(true)
                .expect("mock daemon nonblocking");
            let state = Arc::new(MockDaemonState {
                status: Mutex::new(status),
                settings: Mutex::new(settings),
                requests: Mutex::new(Vec::new()),
            });
            let stop = Arc::new(AtomicBool::new(false));
            let thread_state = Arc::clone(&state);
            let thread_stop = Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            handle_mock_request(&mut stream, &thread_state);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                state,
                stop,
                thread: Some(thread),
            }
        }

        fn requests(&self) -> Vec<(String, String)> {
            self.state.requests.lock().expect("requests lock").clone()
        }
    }

    impl Drop for MockDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn handle_mock_request(stream: &mut UnixStream, state: &MockDaemonState) {
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 4096];
        let header_end = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position;
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        };
        let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let body_start = header_end + 4;
        while buffer.len() < body_start + content_length {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
        let body = String::from_utf8_lossy(
            &buffer[body_start..buffer.len().min(body_start + content_length)],
        )
        .into_owned();
        let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let target = parts.next().unwrap_or_default().to_string();
        state
            .requests
            .lock()
            .expect("requests lock")
            .push((format!("{method} {target}"), body.clone()));
        let response_value = match (method.as_str(), target.as_str()) {
            ("GET", "/v1/status") => {
                serde_json::to_value(state.status.lock().expect("status lock").clone())
            }
            ("GET", "/v1/settings") => {
                let settings = ordonnanz_control::daemon::SettingsDocument {
                    window: state.settings.lock().expect("settings lock").clone(),
                    ..Default::default()
                };
                serde_json::to_value(ordonnanz_control::daemon::SettingsResponse {
                    settings,
                    capabilities: Vec::new(),
                })
            }
            ("POST", "/v1/down") => {
                let response = StatusResponse {
                    state: "idle".into(),
                    ..StatusResponse::default()
                };
                *state.status.lock().expect("status lock") = response.clone();
                serde_json::to_value(response)
            }
            ("POST", "/v1/up") => {
                let requested = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("profile")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    });
                let response = StatusResponse {
                    state: "starting".to_string(),
                    profile: requested,
                    ..StatusResponse::default()
                };
                *state.status.lock().expect("status lock") = response.clone();
                serde_json::to_value(response)
            }
            _ => Ok(
                serde_json::json!({ "error": { "code": "ENOENT", "message": "missing", "exit": 1 } }),
            ),
        };
        let rendered = response_value
            .map(|value| value.to_string())
            .unwrap_or_else(|_| "{}".to_string());
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rendered.len(),
            rendered
        );
        let _ = stream.write_all(reply.as_bytes());
        let _ = stream.flush();
    }

    #[test]
    fn emergency_stop_clears_reconnect_and_verifies_idle_over_the_socket() {
        let (dir, socket) = temp_socket("emergency");
        let mock = MockDaemon::start(
            &socket,
            StatusResponse {
                state: "starting".into(),
                profile: Some("work".into()),
                ..Default::default()
            },
            WindowSettings::default(),
        );
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        supervisor.write_reconnect_record("work").unwrap();
        let bridge = DesktopBridge::new(socket);
        assert_eq!(bridge.recover(&supervisor).unwrap().state, "idle");
        assert!(supervisor.take_reconnect_record().is_none());
        let requests = mock.requests();
        assert!(
            requests
                .iter()
                .any(|(path, body)| path == "POST /v1/down" && body.contains(r#""force":true"#))
        );
        assert_eq!(requests.last().unwrap().0, "GET /v1/status");
        drop(mock);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn emergency_recovery_reports_a_stalled_external_core_without_replacing_it() {
        let (directory, socket) = temp_socket("stall");
        let listener = UnixListener::bind(&socket).unwrap();
        let (release, stalled) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            drop(listener.accept().unwrap());
            let (_request, _) = listener.accept().unwrap();
            stalled.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        supervisor.write_reconnect_record("work").unwrap();
        let bridge = DesktopBridge::with_timeout(socket, Duration::from_millis(250));
        let result = bridge.recover(&supervisor);
        release.send(()).unwrap();
        server.join().unwrap();
        assert!(result.unwrap_err().message.contains("external core"));
        assert!(supervisor.take_reconnect_record().is_none());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn recovery_restarts_only_an_owned_core_when_the_socket_is_unavailable() {
        let (directory, socket) = temp_socket("recover");
        let supervisor = CoreSupervisor::new(socket, None);
        assert!(
            supervisor
                .prepare_recovery()
                .unwrap_err()
                .contains("external")
        );
        let child = Command::new("/bin/sh")
            .args(["-c", "read -r line"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        supervisor.state.lock().unwrap().child = Some(child);
        assert!(
            supervisor
                .prepare_recovery()
                .unwrap_err()
                .contains("restart failed")
        );
        let mut state = supervisor.state.lock().unwrap();
        assert!(state.child.as_mut().unwrap().try_wait().unwrap().is_some());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn safe_close_forces_down_and_records_reconnect_intent() {
        let (directory, socket) = temp_socket("safe-close");
        let mock = MockDaemon::start(
            &socket,
            StatusResponse {
                state: "active".to_string(),
                profile: Some("work".to_string()),
                generation: 1,
                ..StatusResponse::default()
            },
            WindowSettings::default(),
        );
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        let child = Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleeper");
        let pid = child.id();
        let binary = PathBuf::from("/bin/sleep");
        supervisor
            .write_pid_record(pid, &binary)
            .expect("write pid record");
        {
            let mut state = supervisor.state.lock().expect("state lock");
            state.child = Some(child);
            state.managed = Some(ManagedCore {
                pid,
                binary: binary.clone(),
            });
        }
        supervisor.finish(false);
        let requests = mock.requests();
        assert!(
            requests
                .iter()
                .any(|(request, _)| request == "GET /v1/status"),
            "{requests:?}"
        );
        assert!(
            requests
                .iter()
                .any(|(request, _)| request == "POST /v1/down"),
            "{requests:?}"
        );
        let record = supervisor
            .take_reconnect_record()
            .expect("reconnect record written");
        assert_eq!(record.profile, "work");
        assert!(!supervisor.pid_file.exists());
        assert!(!process_matches(pid, &binary));
        drop(mock);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn recovery_restarts_an_attached_managed_core_from_its_pid_record() {
        let (directory, socket) = temp_socket("attached-restart");
        let sleeper = spawn_orphan_sleeper();
        let binary = PathBuf::from("/bin/sleep");
        let supervisor = CoreSupervisor::new(socket, Some(directory.join("missing-ordonnanzd")));
        supervisor
            .write_pid_record(sleeper, &binary)
            .expect("pid record");
        {
            let mut state = supervisor.state.lock().expect("state lock");
            state.managed = Some(ManagedCore {
                pid: sleeper,
                binary: binary.clone(),
            });
        }
        let error = supervisor.restart_for_recovery().unwrap_err();
        assert!(error.contains("restart failed"), "{error}");
        assert!(!process_matches(sleeper, &binary));
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn auto_reconnect_reopens_only_when_enabled_with_pending_intent() {
        let (directory, socket) = temp_socket("reconnect");
        let mock = MockDaemon::start(
            &socket,
            StatusResponse::default(),
            WindowSettings {
                auto_reconnect: true,
                keep_core_running_in_background: false,
                ..WindowSettings::default()
            },
        );
        let supervisor = CoreSupervisor::new(socket.clone(), None);
        supervisor
            .write_reconnect_record("work")
            .expect("write reconnect record");
        supervisor.auto_reconnect_after_reopen(Default::default());
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if mock
                .requests()
                .iter()
                .any(|(request, _)| request == "POST /v1/up")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "auto reconnect did not call up: {:?}",
                mock.requests()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!supervisor.reconnect_file.exists());
        let up_body = mock
            .requests()
            .into_iter()
            .find(|(request, _)| request == "POST /v1/up")
            .map(|(_, body)| body)
            .expect("up body");
        assert!(up_body.contains("work"), "{up_body}");
        mock.state
            .settings
            .lock()
            .expect("settings lock")
            .auto_reconnect = false;
        let up_calls = mock
            .requests()
            .iter()
            .filter(|(request, _)| request == "POST /v1/up")
            .count();
        supervisor
            .write_reconnect_record("other")
            .expect("write reconnect record");
        supervisor.auto_reconnect_after_reopen(Default::default());
        std::thread::sleep(Duration::from_millis(100));
        let after = mock
            .requests()
            .iter()
            .filter(|(request, _)| request == "POST /v1/up")
            .count();
        assert_eq!(up_calls, after, "auto reconnect off must not call up");
        assert!(!supervisor.reconnect_file.exists());
        drop(mock);
        let _ = fs::remove_dir_all(directory);
    }
}

#[cfg(test)]
mod tests {
    use super::startup_watch::StuckRoutesWatch;
    use super::*;

    #[test]
    fn reconnect_decision_handles_recovered_interrupted_sessions() {
        let settings = WindowSettings::default();
        for state in ["active", "starting", "stopping"] {
            let live = StatusResponse {
                state: state.into(),
                ..Default::default()
            };
            assert_eq!(
                reconnect_profile_on_reopen(Some("old".into()), &settings, Some(&live)),
                None
            );
        }
        assert!(settings.auto_reconnect);
        assert!(!settings.keep_core_running_in_background);
        assert_eq!(
            reconnect_profile_on_reopen(Some("work".to_string()), &settings, None),
            Some("work".to_string())
        );
        let mut off = settings.clone();
        off.auto_reconnect = false;
        assert_eq!(
            reconnect_profile_on_reopen(Some("work".to_string()), &off, None),
            None
        );
        let mut background = settings.clone();
        background.keep_core_running_in_background = true;
        assert_eq!(
            reconnect_profile_on_reopen(Some("work".to_string()), &background, None),
            None
        );
        let interrupted = StatusResponse {
            state: "error".to_string(),
            profile: Some("work".to_string()),
            last_exit_reason: Some(
                "system-proxy session was interrupted by a daemon restart".to_string(),
            ),
            ..StatusResponse::default()
        };
        assert_eq!(
            reconnect_profile_on_reopen(None, &settings, Some(&interrupted)),
            Some("work".to_string())
        );
        let unrelated = StatusResponse {
            state: "error".to_string(),
            profile: Some("work".to_string()),
            last_exit_reason: Some("invalid configuration".to_string()),
            ..StatusResponse::default()
        };
        assert_eq!(
            reconnect_profile_on_reopen(None, &settings, Some(&unrelated)),
            None
        );
    }

    #[test]
    fn stalled_routes_watch_recovers_after_grace_and_resets_on_stage_change() {
        let start = Instant::now();
        let routes = StatusResponse {
            state: "starting".to_string(),
            profile: Some("work".to_string()),
            since: Some(100),
            startup_stage: Some("routes".to_string()),
            ..StatusResponse::default()
        };
        let mut watch = StuckRoutesWatch::new();
        assert_eq!(watch.evaluate(&routes, 0, start), None);
        assert_eq!(
            watch.evaluate(&routes, 0, start + Duration::from_secs(29)),
            None
        );
        assert_eq!(
            watch.evaluate(&routes, 0, start + Duration::from_secs(31)),
            Some("work".to_string())
        );

        assert_eq!(
            watch.evaluate(&routes, 0, start + Duration::from_secs(32)),
            None
        );
        assert_eq!(
            watch.evaluate(&routes, 0, start + Duration::from_secs(64)),
            Some("work".to_string())
        );
        assert_eq!(
            watch.evaluate(&routes, 0, start + Duration::from_secs(65)),
            None
        );
        assert_eq!(
            watch.evaluate(&routes, 0, start + Duration::from_secs(97)),
            None
        );

        let resolver = StatusResponse {
            startup_stage: Some("resolver".to_string()),
            ..routes
        };
        let mut resolver_watch = StuckRoutesWatch::new();
        assert_eq!(resolver_watch.evaluate(&resolver, 0, start), None);
        assert_eq!(
            resolver_watch.evaluate(&resolver, 0, start + Duration::from_secs(600)),
            None
        );
    }

    #[test]
    fn stalled_routes_watch_scales_grace_with_windows_bypass_prefixes() {
        let start = Instant::now();
        let routes = StatusResponse {
            state: "starting".to_string(),
            profile: Some("work".to_string()),
            since: Some(100),
            startup_stage: Some("routes".to_string()),
            ..StatusResponse::default()
        };
        let mut watch = StuckRoutesWatch::new();
        assert_eq!(watch.evaluate(&routes, 10, start), None);
        assert_eq!(
            watch.evaluate(&routes, 10, start + Duration::from_secs(49)),
            None
        );
        assert_eq!(
            watch.evaluate(&routes, 10, start + Duration::from_secs(51)),
            Some("work".to_string())
        );
        let without_profile = StatusResponse {
            profile: None,
            last_profile: None,
            ..routes
        };
        let mut orphan = StuckRoutesWatch::new();
        assert_eq!(orphan.evaluate(&without_profile, 0, start), None);
        assert_eq!(
            orphan.evaluate(&without_profile, 0, start + Duration::from_secs(31)),
            None
        );
    }
}

#[cfg(test)]
mod session_host_tests {
    use super::*;

    #[test]
    fn only_a_matching_session_image_can_host_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("ordonnanzd.exe");
        let host = dir.path().join("ordonnanz-session-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.exe");
        fs::write(&binary, b"abc").unwrap();
        assert_eq!(verified_session_host(&binary), None);
        fs::write(&host, b"bad").unwrap();
        assert_eq!(verified_session_host(&binary), None);
        fs::write(&host, b"abc").unwrap();
        assert_eq!(verified_session_host(&binary), Some(host));
        fs::write(&binary, b"new").unwrap();
        assert_eq!(verified_session_host(&binary), None);
    }
}
