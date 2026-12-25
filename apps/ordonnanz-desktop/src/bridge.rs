//! Typed, least-privilege bridge between the Tauri webview and the daemon control socket.
//!
//! Every request goes through `DaemonClient` to `/v1`; the bridge never exposes raw shell,
//! filesystem or network actions. Errors use one structured shape (stable code, message,
//! optional hint, CLI exit code and transport kind) and pass through redaction. Blocking
//! daemon calls run on a worker with a bounded timeout and optional cancellation flag.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::{
    ApplyRequest, ApplyResponse, DaemonClient, DaemonClientError, DaemonError, DnsFlushResponse,
    DnsStatusResponse, DownRequest, EventEntry, LiveUpdateRequest, LogEntry, ProbeRequest,
    ProbeResponse, ProfileView, RouteResolveResponse, RoutingLogEntry, SettingsResponse,
    StatusResponse, UpRequest,
};
use ordonnanz_control::recovery::{HostRecoveryState, RecoveryBundle, RecoveryStatusResponse};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::{CoreStart, CoreSupervisor};
use crate::ne_host;

/// Default request timeout for bridge operations.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const RECOVERY_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
static RECOVERY_CHAIN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn new_recovery_chain_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let sequence = RECOVERY_CHAIN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("desktop-{}-{nanos}-{sequence}", std::process::id())
}

/// Structured error returned to the webview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeError {
    /// Stable error code, for example `ENOENT`, `ETIMEDOUT` or `ECANCELLED`.
    pub code: String,
    /// One-line human message, redacted before leaving the host.
    pub message: String,
    /// Optional actionable hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// CLI-style exit status (69 unavailable, 77 permission, 78 config, 64 invalid, 1 other).
    pub exit: i32,
    /// Transport category: `api`, `unavailable`, `protocol`, `timeout` or `cancelled`.
    pub kind: String,
}

impl BridgeError {
    pub(crate) fn transport(kind: &str, code: &str, message: impl Into<String>, exit: i32) -> Self {
        let message = ordonnanz_observe::redaction::redact(&message.into());
        Self {
            code: code.to_string(),
            message,
            hint: None,
            exit,
            kind: kind.to_string(),
        }
    }

    /// Invalid bridge arguments.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::transport("api", "EINVAL", message, 64)
    }

    /// Timed out waiting for the daemon.
    pub fn timeout() -> Self {
        Self::transport(
            "timeout",
            "ETIMEDOUT",
            "the daemon did not answer before the bridge timeout",
            1,
        )
    }

    /// Cancelled by the caller.
    pub fn cancelled() -> Self {
        Self::transport("cancelled", "ECANCELLED", "the request was cancelled", 1)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::transport("protocol", "EINTERNAL", message, 1)
    }
}

fn unavailable_core_error(socket: &std::path::Path, reason: &str) -> BridgeError {
    let mut error = BridgeError::transport(
        "unavailable",
        "EUNAVAILABLE",
        format!("{}: {reason}", socket.display()),
        ordonnanz_control::daemon::EXIT_UNAVAILABLE,
    );
    error.hint = Some(
        "The desktop host could not start its managed ordonnanzd core. Check the installation and permissions, then retry."
            .to_string(),
    );
    error
}

impl From<DaemonClientError> for BridgeError {
    fn from(error: DaemonClientError) -> Self {
        match error {
            DaemonClientError::Unavailable(message) => {
                let mut error = Self::transport(
                    "unavailable",
                    "EUNAVAILABLE",
                    message,
                    ordonnanz_control::daemon::EXIT_UNAVAILABLE,
                );
                error.hint = Some(
                    "Start the ordonnanzd daemon (ordonnanzd serve), or point ORDONNANZ_DAEMON_SOCKET at its control socket, then retry.".to_string(),
                );
                error
            }
            DaemonClientError::Protocol(message) => {
                Self::transport("protocol", "EPROTOCOL", message, 1)
            }
            DaemonClientError::Api(DaemonError {
                code,
                message,
                hint,
                exit,
            }) => Self {
                code,
                message: ordonnanz_observe::redaction::redact(&message),
                hint: hint.map(|hint| ordonnanz_observe::redaction::redact(&hint)),
                exit,
                kind: "api".to_string(),
            },
        }
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BridgeError {}

/// Resolve the daemon control endpoint the same way `ordonnanzd serve` does.
#[cfg(test)]
fn default_control_socket(
    runtime: Option<PathBuf>,
    state: Option<PathBuf>,
    home: Option<PathBuf>,
) -> PathBuf {
    ordonnanz_control::daemon::control_endpoint(
        runtime.as_deref(),
        state.as_deref(),
        home.as_deref(),
        None,
        None,
    )
}

/// Resolve the daemon control endpoint with explicit platform user scope values.
fn default_control_endpoint(
    runtime: Option<PathBuf>,
    state: Option<PathBuf>,
    home: Option<PathBuf>,
    domain: Option<String>,
    user: Option<String>,
) -> PathBuf {
    ordonnanz_control::daemon::control_endpoint(
        runtime.as_deref(),
        state.as_deref(),
        home.as_deref(),
        domain.as_deref(),
        user.as_deref(),
    )
}

/// Resolve the daemon control endpoint from `ORDONNANZ_DAEMON_SOCKET` or the platform
/// default (XDG runtime/state on Unix, per-user named pipe on Windows).
pub fn control_socket_from_env() -> PathBuf {
    std::env::var_os("ORDONNANZ_DAEMON_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let user = std::env::var("USERNAME")
                .ok()
                .or_else(|| std::env::var("USER").ok());
            default_control_endpoint(
                std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
                std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
                std::env::var_os("HOME").map(PathBuf::from),
                std::env::var("USERDOMAIN").ok(),
                user,
            )
        })
}

/// Mach service name advertised by the signed macOS Network Extension provider.
#[cfg(any(target_os = "macos", test))]
pub const NE_MACH_SERVICE: &str = "group.org.ordonnanz.desktop.packet-tunnel";

/// Resolve the optional legacy Unix-socket Network Extension dev path from
/// `ORDONNANZ_NE_SOCKET`. Signed builds use the provider XPC endpoint instead.
pub fn ne_socket_from_env() -> Option<PathBuf> {
    std::env::var_os("ORDONNANZ_NE_SOCKET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Shared cancellation flag for one bridge call.
#[derive(Debug, Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    /// Create a fresh, uncancelled flag.
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation; the pending bridge call returns `ECANCELLED`.
    #[cfg(test)]
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Commands understood by the typed desktop bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum BridgeCommand {
    /// `GET /v1/status`.
    Status,
    /// `POST /v1/up`.
    Up {
        /// Optional profile name.
        #[serde(default)]
        profile: Option<String>,
    },
    /// `POST /v1/down`.
    Down {
        /// Force teardown.
        #[serde(default)]
        force: bool,
    },
    /// `POST /v1/apply`.
    Apply {
        /// Configuration document.
        config: Value,
        /// Validate only.
        #[serde(default)]
        dry_run: bool,
    },
    /// `GET /v1/profiles`.
    Profiles,
    /// `GET /v1/routes/resolve`.
    ResolveRoute {
        /// Target domain or address.
        target: String,
        /// `tcp` or `udp`.
        network: String,
        /// Destination port.
        port: u16,
    },
    /// `GET /v1/dns`.
    DnsStatus,
    /// `POST /v1/dns/flush`.
    DnsFlush,
    /// `POST /v1/probe`.
    Probe {
        /// Optional timeout seconds.
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// `GET /v1/logs`.
    Logs {
        /// Whether to follow.
        #[serde(default)]
        follow: bool,
        /// Optional offset.
        #[serde(default)]
        since: Option<usize>,
    },
    /// `GET /v1/events`.
    Events,
    /// `GET /v1/recovery`.
    Recovery,
    /// Bounded call to one allowlisted `/v1/` daemon control endpoint.
    Daemon {
        /// HTTP method: GET, POST, PUT, DELETE or PATCH.
        method: String,
        /// Daemon API path starting with `/v1/` plus optional query string.
        path: String,
        /// Optional JSON request body.
        #[serde(default)]
        body: Option<Value>,
    },
}

/// Typed bridge response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum BridgeResponse {
    /// Status response.
    Status(StatusResponse),
    /// Up response.
    Up(StatusResponse),
    /// Down response.
    Down(StatusResponse),
    /// Apply response.
    Apply(ApplyResponse),
    /// Profiles response.
    Profiles(Vec<ProfileView>),
    /// Route resolve response.
    ResolveRoute(RouteResolveResponse),
    /// DNS status response.
    DnsStatus(DnsStatusResponse),
    /// DNS flush response.
    DnsFlush(DnsFlushResponse),
    /// Probe response.
    Probe(ProbeResponse),
    /// Logs response.
    Logs(Vec<LogEntry>),
    /// Events response.
    Events(Vec<EventEntry>),
    /// Combined host and daemon Auto Recovery state.
    Recovery(RecoveryBundle),
    /// Raw JSON response from a validated daemon `/v1/` endpoint.
    Daemon(Value),
}

fn validate_bridge_request(method: &str, path: &str) -> Result<String, String> {
    let method = method.trim().to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
        return Err("bridge method must be GET, POST, PUT, DELETE or PATCH".to_string());
    }
    if !path.starts_with("/v1/") {
        return Err("bridge path must start with /v1/".to_string());
    }
    if path.len() > 2048
        || path
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || path.contains("..")
    {
        return Err("bridge path is invalid or too long".to_string());
    }
    Ok(method)
}

/// Typed daemon bridge with bounded timeout and cancellation.
#[derive(Debug, Clone)]
pub struct DesktopBridge {
    transition: Arc<std::sync::Mutex<()>>,
    stop_generation: Arc<AtomicU64>,
    client: DaemonClient,
    timeout: Duration,
    ne_socket: Option<PathBuf>,
    supervisor: Option<Arc<CoreSupervisor>>,
}

impl DesktopBridge {
    /// Build a bridge for the control socket at `socket`.
    pub fn new(socket: PathBuf) -> Self {
        Self {
            transition: Arc::default(),
            stop_generation: Arc::default(),
            client: DaemonClient::new(socket),
            timeout: DEFAULT_TIMEOUT,
            ne_socket: None,
            supervisor: None,
        }
    }

    /// Build a bridge with an explicit timeout.
    pub fn with_timeout(socket: PathBuf, timeout: Duration) -> Self {
        Self {
            transition: Arc::default(),
            stop_generation: Arc::default(),
            client: DaemonClient::new(socket),
            timeout,
            ne_socket: None,
            supervisor: None,
        }
    }

    /// Attach the core supervisor so an unavailable daemon is started or attached before a
    /// bridge operation fails with `EUNAVAILABLE`.
    #[must_use]
    pub fn with_supervisor(mut self, supervisor: Arc<CoreSupervisor>) -> Self {
        self.supervisor = Some(supervisor);
        self
    }

    /// Build from `ORDONNANZ_DAEMON_SOCKET` (or the daemon's default runtime path) and
    /// optional `ORDONNANZ_NE_SOCKET` for the native macOS Network Extension.
    pub fn from_env() -> Self {
        Self::for_managed_core(control_socket_from_env())
    }

    /// Reuse the host's provider channel when reconnecting on the supervisor socket.
    pub(crate) fn for_managed_core(socket: PathBuf) -> Self {
        let mut bridge = Self::new(socket);
        bridge.ne_socket = ne_socket_from_env();
        bridge
    }

    fn native_mode_active(&self, cancel: Option<&CancelFlag>) -> bool {
        self.run_with(cancel, |client| client.settings())
            .map(|response| response.settings.connection.mode == "native")
            .unwrap_or(false)
    }

    /// Attach the managed daemon when macOS starts the provider without a Connect click.
    #[cfg(target_os = "macos")]
    pub(crate) fn observe_native_sessions(&self) {
        static HOST: std::sync::OnceLock<DesktopBridge> = std::sync::OnceLock::new();
        extern "C" fn attach() {
            let Some(host) = HOST.get() else { return };
            let _ = std::thread::Builder::new()
                .name("native-attach".into())
                .spawn(move || {
                    // App-initiated starts already perform their own attach under this lock.
                    let Ok(_transition) = host.transition.try_lock() else {
                        return;
                    };
                    if ne_host::session_state(true) == 2 && host.native_mode_active(None) {
                        let _ = host.run_with(None, |client| client.ne_attach());
                    }
                });
        }
        if self.ne_socket.is_none() && HOST.set(self.clone()).is_ok() {
            ne_host::observe(attach);
        }
    }

    /// Save/update the native VPN profile for `profile`.
    ///
    /// # Errors
    ///
    /// Returns a structured bridge error when the host/profile call fails.
    pub fn native_install_profile(
        &self,
        profile: Option<String>,
        wifi_on_demand: bool,
    ) -> Result<(), BridgeError> {
        let socket = self
            .ne_socket
            .clone()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mtu = self
            .run_with(None, |client| client.settings())?
            .settings
            .connection
            .mtu;
        self.run_worker(None, move || {
            ne_host::install_profile(&socket, profile.as_deref(), mtu, wifi_on_demand)
                .map_err(|message| BridgeError::transport("api", "ENE", message, 1))
        })
    }

    /// Remove the native VPN profile for `profile`.
    ///
    /// # Errors
    ///
    /// Returns a structured bridge error when the host call fails.
    pub fn native_remove_profile(&self, profile: Option<String>) -> Result<(), BridgeError> {
        self.run_worker(None, move || {
            ne_host::remove_profile(profile.as_deref())
                .map_err(|message| BridgeError::transport("api", "ENE", message, 1))
        })
    }

    /// Run one operation off the UI thread with timeout and optional cancellation.
    fn run_worker<T, F>(&self, cancel: Option<&CancelFlag>, operation: F) -> Result<T, BridgeError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, BridgeError> + Send + 'static,
    {
        if cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(BridgeError::cancelled());
        }
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let result = operation();
            let _ = sender.send(result);
        });
        let deadline = Instant::now() + self.timeout;
        loop {
            if cancel.is_some_and(CancelFlag::is_cancelled) {
                return Err(BridgeError::cancelled());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(BridgeError::timeout());
            }
            let remaining = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            match receiver.recv_timeout(remaining) {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(BridgeError::internal("bridge worker stopped unexpectedly"));
                }
            }
        }
    }

    /// Run one daemon operation off the UI thread with timeout and optional cancellation.
    /// When a managed core is attached and the daemon endpoint is unavailable, ensure the
    /// core is running, retry the operation once and surface the real startup failure.
    fn run_with<T, F>(&self, cancel: Option<&CancelFlag>, operation: F) -> Result<T, BridgeError>
    where
        T: Send + 'static,
        F: Fn(DaemonClient) -> Result<T, DaemonClientError> + Send + 'static,
    {
        let client = self.client.clone();
        let supervisor = self.supervisor.clone();
        self.run_worker(cancel, move || {
            match operation(client.clone()).map_err(BridgeError::from) {
                Err(error) if error.code == "EUNAVAILABLE" => {
                    let Some(supervisor) = supervisor.as_ref() else {
                        return Err(error);
                    };
                    if let CoreStart::Unavailable(reason) = supervisor.ensure() {
                        return Err(unavailable_core_error(client.socket(), &reason));
                    }
                    operation(client).map_err(BridgeError::from)
                }
                result => result,
            }
        })
    }

    fn start_network_extension(
        &self,
        profile: Option<String>,
        mtu: u16,
        generation: u64,
        cancel: Option<&CancelFlag>,
    ) -> Result<StatusResponse, BridgeError> {
        let socket = self
            .ne_socket
            .clone()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let use_xpc = socket.is_empty();
        self.check_start(generation)?;
        self.run_worker(cancel, move || {
            ne_host::start(&socket, profile.as_deref(), mtu)
                .map_err(|message| BridgeError::transport("api", "ENE", message, 1))
        })?;
        let result = (|| {
            self.check_start(generation)?;
            if use_xpc {
                self.run_with(cancel, |client| client.ne_attach())?;
            }
            self.wait_for_extension_session(generation, cancel)
        })();
        if result.is_err() {
            // The provider may still be waiting for its handshake when attachment fails.
            ne_host::stop().map_err(|message| BridgeError::transport("api", "ENE", message, 1))?;
        }
        result
    }

    fn wait_for_extension_session(
        &self,
        generation: u64,
        cancel: Option<&CancelFlag>,
    ) -> Result<StatusResponse, BridgeError> {
        let deadline = Instant::now() + Duration::from_secs(15).min(self.timeout);
        loop {
            self.check_start(generation)?;
            let status = self.run_with(cancel, |client| client.status())?;
            let native = ne_host::session_state(false);
            self.check_start(generation)?;
            if status.state == "active" && native == 1 {
                return Ok(status);
            }
            if status.state == "error" || !matches!(native, 1 | 2) {
                return Err(BridgeError::transport(
                    "api",
                    "ENE",
                    "Native VPN startup failed. Check the profile and extension approval.",
                    1,
                ));
            }
            if Instant::now() >= deadline {
                return Err(BridgeError::timeout());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_network_extension(
        &self,
        force: bool,
        cancel: Option<&CancelFlag>,
    ) -> Result<StatusResponse, BridgeError> {
        self.run_worker(cancel, || {
            ne_host::stop().map_err(|message| BridgeError::transport("api", "ENE", message, 1))
        })?;
        let deadline = Instant::now() + Duration::from_secs(2).min(self.timeout);
        while Instant::now() < deadline {
            if cancel.is_some_and(CancelFlag::is_cancelled) {
                return Err(BridgeError::cancelled());
            }
            if let Ok(status) = self.status_with(cancel) {
                if status.state == "idle" && self.native_session_state()? == 0 {
                    return Ok(status);
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let request = DownRequest {
            force: Some(force),
            reconcile: None,
        };
        let status = self.run_with(cancel, move |client| client.down(&request))?;
        if self.native_session_state()? != 0 {
            return Err(BridgeError::timeout());
        }
        Ok(status)
    }

    fn native_session_state(&self) -> Result<i32, BridgeError> {
        self.run_worker(None, || Ok(ne_host::session_state(false)))
    }

    fn check_start(&self, generation: u64) -> Result<(), BridgeError> {
        if self.stop_generation.load(Ordering::SeqCst) == generation {
            Ok(())
        } else {
            Err(BridgeError::cancelled())
        }
    }

    fn up_with(
        &self,
        profile: Option<String>,
        generation: u64,
        cancel: Option<&CancelFlag>,
    ) -> Result<StatusResponse, BridgeError> {
        let _transition = self.transition.try_lock().map_err(|_| {
            BridgeError::transport("api", "EBUSY", "Connection change in progress", 1)
        })?;
        self.check_start(generation)?;
        if cfg!(target_os = "macos") || self.ne_socket.is_some() {
            let connection = self
                .run_with(cancel, |client| client.settings())?
                .settings
                .connection;
            if connection.mode == "native" || !cfg!(target_os = "macos") {
                let current = self.run_with(cancel, |client| client.status())?;
                if current.state == "active" {
                    if profile.is_none() || profile == current.profile {
                        return Ok(current);
                    }
                    self.stop_network_extension(false, cancel)?;
                    self.check_start(generation)?;
                }
                return self.start_network_extension(profile, connection.mtu, generation, cancel);
            }
            if matches!(
                connection.mode.as_str(),
                "tun" | "tun+system-proxy" | "tun+local-proxy" | "optimizer"
            ) {
                let current = self.run_with(cancel, |client| client.status())?;
                if matches!(current.state.as_str(), "active" | "starting")
                    && (profile.is_none() || profile == current.profile)
                {
                    return Ok(current);
                }
                self.check_start(generation)?;
                crate::macos_tun::request_local_network_permission();
                let socket = crate::macos_tun::helper_socket_path(self.client.socket());
                crate::macos_tun::ensure_helper_running(&socket, false)
                    .map_err(|message| BridgeError::transport("auth", "EAUTH", message, 77))?;
            }
        }
        self.check_start(generation)?;
        let request = UpRequest {
            profile,
            wait: Some(false),
            auto_recovery: Some(true),
            recovery_chain: Some(new_recovery_chain_id()),
        };
        self.run_with(cancel, move |client| client.up(&request))
    }

    fn down_with(
        &self,
        force: bool,
        cancel: Option<&CancelFlag>,
    ) -> Result<StatusResponse, BridgeError> {
        self.stop_generation.fetch_add(1, Ordering::SeqCst);
        // A stop must follow any in-flight permission prompt or native start.
        let _transition = self
            .transition
            .lock()
            .map_err(|_| BridgeError::internal("Connection state unavailable"))?;
        self.stop_locked(force, cancel)
    }

    fn stop_locked(
        &self,
        force: bool,
        cancel: Option<&CancelFlag>,
    ) -> Result<StatusResponse, BridgeError> {
        let use_native = if cfg!(target_os = "macos") {
            self.native_mode_active(cancel)
        } else {
            self.ne_socket.is_some()
        };
        if use_native {
            return self.stop_network_extension(force, cancel);
        }
        let request = DownRequest {
            force: Some(force),
            reconcile: None,
        };
        self.run_with(cancel, move |client| client.down(&request))
    }

    /// Recover after the current transition releases the bridge within a bounded wait.
    pub(crate) fn recover(
        &self,
        supervisor: &crate::core::CoreSupervisor,
    ) -> Result<StatusResponse, BridgeError> {
        self.stop_generation.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + self.timeout + RECOVERY_REQUEST_TIMEOUT;
        let _transition = loop {
            match self.transition.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(BridgeError::internal("Connection state unavailable"));
                }
                Err(std::sync::TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    return Err(BridgeError::transport(
                        "timeout",
                        "EBUSY",
                        "A connection change is still running. Check for a system prompt, then retry recovery.",
                        1,
                    ));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        };
        let recovery = Self {
            timeout: self.timeout.min(RECOVERY_REQUEST_TIMEOUT),
            ..self.clone()
        };
        supervisor
            .prepare_recovery()
            .map_err(BridgeError::internal)?;

        // The native provider can outlive the daemon. Stop it through the system
        // bridge, including when daemon settings are unavailable.
        let native = recovery.ne_socket.is_some()
            || (cfg!(target_os = "macos") && recovery.native_session_state()? != 0);
        if native {
            recovery.run_worker(None, || {
                ne_host::stop().map_err(|message| BridgeError::transport("api", "ENE", message, 1))
            })?;
        }

        let status = match recovery.force_down_and_verify_idle() {
            Err(error) if matches!(error.kind.as_str(), "timeout" | "unavailable") => {
                supervisor
                    .restart_for_recovery()
                    .map_err(BridgeError::internal)?;
                recovery.force_down_and_verify_idle()
            }
            result => result,
        }?;
        if native {
            let deadline = Instant::now() + recovery.timeout;
            while recovery.native_session_state()? != 0 {
                if Instant::now() >= deadline {
                    return Err(BridgeError::internal(
                        "macOS has not confirmed that the VPN stopped. Retry recovery.",
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        Ok(status)
    }

    fn force_down_and_verify_idle(&self) -> Result<StatusResponse, BridgeError> {
        let request = DownRequest {
            force: Some(true),
            reconcile: Some(true),
        };
        self.run_with(None, move |client| client.down(&request))?;
        let status = self.status()?;
        if status.state != "idle" {
            return Err(BridgeError::internal(
                "Core has not confirmed disconnection. Retry recovery.",
            ));
        }
        Ok(status)
    }

    /// Execute one typed bridge command.
    pub fn execute(
        &self,
        command: BridgeCommand,
        cancel: Option<&CancelFlag>,
    ) -> Result<BridgeResponse, BridgeError> {
        match command {
            BridgeCommand::Status => self.status_with(cancel).map(BridgeResponse::Status),
            BridgeCommand::Up { profile } => self
                .up_with(profile, self.stop_generation.load(Ordering::SeqCst), cancel)
                .map(BridgeResponse::Up),
            BridgeCommand::Down { force } => {
                self.down_with(force, cancel).map(BridgeResponse::Down)
            }
            BridgeCommand::Apply { config, dry_run } => {
                let request = ApplyRequest { config, dry_run };
                self.run_with(cancel, move |client| client.apply(&request))
                    .map(BridgeResponse::Apply)
            }
            BridgeCommand::Profiles => self
                .run_with(cancel, |client| client.profiles())
                .map(BridgeResponse::Profiles),
            BridgeCommand::ResolveRoute {
                target,
                network,
                port,
            } => {
                if !matches!(network.as_str(), "tcp" | "udp") {
                    return Err(BridgeError::invalid("network must be tcp or udp"));
                }
                if target.trim().is_empty() || target.len() > 253 {
                    return Err(BridgeError::invalid("target is empty or too long"));
                }
                self.run_with(cancel, move |client| {
                    client.resolve_route(&target, &network, port)
                })
                .map(BridgeResponse::ResolveRoute)
            }
            BridgeCommand::DnsStatus => self
                .run_with(cancel, |client| client.dns_status())
                .map(BridgeResponse::DnsStatus),
            BridgeCommand::DnsFlush => self
                .run_with(cancel, |client| client.dns_flush())
                .map(BridgeResponse::DnsFlush),
            BridgeCommand::Probe { timeout_secs } => {
                let request = ProbeRequest { timeout_secs };
                self.run_with(cancel, move |client| client.probe(&request))
                    .map(BridgeResponse::Probe)
            }
            BridgeCommand::Logs { follow, since } => self
                .run_with(cancel, move |client| client.logs(follow, since))
                .map(BridgeResponse::Logs),
            BridgeCommand::Events => self
                .run_with(cancel, |client| client.events())
                .map(BridgeResponse::Events),
            BridgeCommand::Recovery => self
                .run_with(cancel, |client| client.recovery_status())
                .map(|status: RecoveryStatusResponse| {
                    BridgeResponse::Recovery(RecoveryBundle {
                        host: HostRecoveryState::default(),
                        daemon: status.report,
                    })
                }),
            BridgeCommand::Daemon { method, path, body } => {
                let method =
                    validate_bridge_request(&method, &path).map_err(BridgeError::invalid)?;
                self.run_with(cancel, move |client| {
                    let bytes = match body.as_ref() {
                        Some(value) => serde_json::to_vec(value).map_err(|error| {
                            DaemonClientError::Protocol(format!("cannot encode request: {error}"))
                        })?,
                        None if matches!(method.as_str(), "GET" | "DELETE") => Vec::new(),
                        None => b"{}".to_vec(),
                    };
                    let (_, _, text) = client.request_raw(
                        &method,
                        &path,
                        if bytes.is_empty() {
                            None
                        } else {
                            Some(bytes.as_slice())
                        },
                    )?;
                    if text.trim().is_empty() {
                        return Ok(Value::Null);
                    }
                    serde_json::from_str(&text).map_err(|error| {
                        DaemonClientError::Protocol(format!("invalid daemon JSON: {error}"))
                    })
                })
                .map(BridgeResponse::Daemon)
            }
        }
    }

    /// `GET /v1/status`.
    pub fn status(&self) -> Result<StatusResponse, BridgeError> {
        self.status_with(None)
    }

    fn status_with(&self, cancel: Option<&CancelFlag>) -> Result<StatusResponse, BridgeError> {
        self.run_with(cancel, |client| {
            let mut status = client.status()?;
            if status.state == "active" {
                let native = ne_host::session_state(true);
                if !matches!(native, -2 | 1)
                    && client.settings()?.settings.connection.mode == "native"
                {
                    reconcile_native_session(&mut status, native);
                }
            }
            Ok(status)
        })
    }

    /// `GET /v1/settings`.
    pub fn settings(&self) -> Result<SettingsResponse, BridgeError> {
        self.run_with(None, |client| client.settings())
    }

    /// Read the actual mixed listener address from the daemon.
    pub fn update_proxy(&self) -> Result<Option<String>, BridgeError> {
        let proxy = self.run_with(None, |client| client.proxy_status())?;
        if proxy.running && proxy.bind.is_none() {
            return Err(BridgeError::invalid(
                "The active proxy has no listener address.",
            ));
        }
        Ok(if proxy.running { proxy.bind } else { None })
    }

    /// `PUT /v1/settings`.
    #[cfg(target_os = "macos")]
    pub fn update_settings(
        &self,
        settings: ordonnanz_control::daemon::SettingsDocument,
    ) -> Result<SettingsResponse, BridgeError> {
        self.run_with(None, move |client| client.update_settings(&settings))
    }

    /// Bring the daemon up, or start the native macOS Network Extension when configured.
    pub fn up(&self, profile: Option<String>) -> Result<StatusResponse, BridgeError> {
        self.up_with(profile, self.stop_generation.load(Ordering::SeqCst), None)
    }

    /// Tear the daemon down, or stop the native macOS Network Extension when configured.
    pub fn down(&self, force: bool) -> Result<StatusResponse, BridgeError> {
        self.down_with(force, None)
    }

    /// `POST /v1/live-update`.
    pub fn live_update(&self, action: &str, transaction: &str) -> Result<bool, BridgeError> {
        let request = LiveUpdateRequest {
            transaction: transaction.to_string(),
            action: action.to_string(),
        };
        self.run_with(None, move |client| client.live_update(&request))
    }

    /// `POST /v1/apply`.
    pub fn apply(&self, config: Value, dry_run: bool) -> Result<ApplyResponse, BridgeError> {
        let request = ApplyRequest { config, dry_run };
        self.run_with(None, move |client| client.apply(&request))
    }

    /// `GET /v1/profiles`.
    pub fn profiles(&self) -> Result<Vec<ProfileView>, BridgeError> {
        self.run_with(None, |client| client.profiles())
    }

    /// `GET /v1/routes/resolve`.
    pub fn resolve_route(
        &self,
        target: String,
        network: String,
        port: u16,
    ) -> Result<RouteResolveResponse, BridgeError> {
        if !matches!(network.as_str(), "tcp" | "udp") {
            return Err(BridgeError::invalid("network must be tcp or udp"));
        }
        if target.trim().is_empty() || target.len() > 253 {
            return Err(BridgeError::invalid("target is empty or too long"));
        }
        self.run_with(None, move |client| {
            client.resolve_route(&target, &network, port)
        })
    }

    /// `GET /v1/dns`.
    pub fn dns_status(&self) -> Result<DnsStatusResponse, BridgeError> {
        self.run_with(None, |client| client.dns_status())
    }

    /// `POST /v1/dns/flush`.
    pub fn dns_flush(&self) -> Result<DnsFlushResponse, BridgeError> {
        self.run_with(None, |client| client.dns_flush())
    }

    /// `POST /v1/probe`.
    pub fn probe(&self, timeout_secs: Option<u64>) -> Result<ProbeResponse, BridgeError> {
        let request = ProbeRequest { timeout_secs };
        self.run_with(None, move |client| client.probe(&request))
    }

    /// `GET /v1/logs`.
    pub fn logs(&self, follow: bool, since: Option<usize>) -> Result<Vec<LogEntry>, BridgeError> {
        self.run_with(None, move |client| client.logs(follow, since))
    }

    /// `GET /v1/routing/logs`.
    pub fn routing_logs(&self, since: Option<usize>) -> Result<Vec<RoutingLogEntry>, BridgeError> {
        self.run_with(None, move |client| client.routing_logs(since))
    }

    /// `GET /v1/events`.
    pub fn events(&self) -> Result<Vec<EventEntry>, BridgeError> {
        self.run_with(None, |client| client.events())
    }

    /// Combined host core supervisor and daemon Auto Recovery state.
    pub fn recovery_bundle(
        &self,
        supervisor: &crate::core::CoreSupervisor,
    ) -> Result<RecoveryBundle, BridgeError> {
        let host = supervisor.host_recovery_state();
        let daemon = match self.run_with(None, |client| client.recovery_status()) {
            Ok(status) => status.report,
            Err(error)
                if matches!(error.kind.as_str(), "unavailable" | "timeout" | "cancelled") =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        Ok(RecoveryBundle { host, daemon })
    }
}

/// Invoke a typed bridge command from Tauri.
#[tauri::command]
pub async fn bridge_execute(
    state: tauri::State<'_, DesktopBridge>,
    supervisor: tauri::State<'_, Arc<crate::core::CoreSupervisor>>,
    command: BridgeCommand,
) -> Result<BridgeResponse, BridgeError> {
    let bridge = state.inner().clone();
    if matches!(&command, BridgeCommand::Recovery) {
        let supervisor = Arc::clone(supervisor.inner());
        return tauri::async_runtime::spawn_blocking(move || {
            bridge
                .recovery_bundle(&supervisor)
                .map(BridgeResponse::Recovery)
        })
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?;
    }
    tauri::async_runtime::spawn_blocking(move || bridge.execute(command, None))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: daemon status.
#[tauri::command]
pub async fn daemon_status(
    state: tauri::State<'_, DesktopBridge>,
) -> Result<StatusResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.status())
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: bring the daemon up.
#[tauri::command]
pub async fn daemon_up(
    state: tauri::State<'_, DesktopBridge>,
    profile: Option<String>,
) -> Result<StatusResponse, BridgeError> {
    let bridge = state.inner().clone();
    let generation = bridge.stop_generation.load(Ordering::SeqCst);
    tauri::async_runtime::spawn_blocking(move || bridge.up_with(profile, generation, None))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Stop a stalled session, restarting the app-owned child when necessary.
#[tauri::command]
pub async fn daemon_recover(
    state: tauri::State<'_, DesktopBridge>,
    supervisor: tauri::State<'_, Arc<crate::core::CoreSupervisor>>,
) -> Result<StatusResponse, BridgeError> {
    let supervisor = supervisor.inner().clone();
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.recover(&supervisor))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: tear the daemon down.
#[tauri::command]
pub async fn daemon_down(
    state: tauri::State<'_, DesktopBridge>,
    force: bool,
) -> Result<StatusResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.down(force))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: apply a configuration document.
#[tauri::command]
pub async fn daemon_apply(
    state: tauri::State<'_, DesktopBridge>,
    config: Value,
    dry_run: bool,
) -> Result<ApplyResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.apply(config, dry_run))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: list profiles.
#[tauri::command]
pub async fn daemon_profiles(
    state: tauri::State<'_, DesktopBridge>,
) -> Result<Vec<ProfileView>, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.profiles())
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: resolve a route.
#[tauri::command]
pub async fn daemon_resolve_route(
    state: tauri::State<'_, DesktopBridge>,
    target: String,
    network: String,
    port: u16,
) -> Result<RouteResolveResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.resolve_route(target, network, port))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: DNS status.
#[tauri::command]
pub async fn daemon_dns_status(
    state: tauri::State<'_, DesktopBridge>,
) -> Result<DnsStatusResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.dns_status())
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: flush DNS cache.
#[tauri::command]
pub async fn daemon_dns_flush(
    state: tauri::State<'_, DesktopBridge>,
) -> Result<DnsFlushResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.dns_flush())
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: run probes.
#[tauri::command]
pub async fn daemon_probe(
    state: tauri::State<'_, DesktopBridge>,
    timeout_secs: Option<u64>,
) -> Result<ProbeResponse, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.probe(timeout_secs))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: read logs.
#[tauri::command]
pub async fn daemon_logs(
    state: tauri::State<'_, DesktopBridge>,
    follow: bool,
    since: Option<usize>,
) -> Result<Vec<LogEntry>, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.logs(follow, since))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: read routing/connection logs.
#[tauri::command]
pub async fn daemon_routing_logs(
    state: tauri::State<'_, DesktopBridge>,
    since: Option<usize>,
) -> Result<Vec<RoutingLogEntry>, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.routing_logs(since))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: read state-change events.
#[tauri::command]
pub async fn daemon_events(
    state: tauri::State<'_, DesktopBridge>,
) -> Result<Vec<EventEntry>, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.events())
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: combined host and daemon Auto Recovery state.
#[tauri::command]
pub async fn daemon_recovery(
    state: tauri::State<'_, DesktopBridge>,
    supervisor: tauri::State<'_, Arc<crate::core::CoreSupervisor>>,
) -> Result<RecoveryBundle, BridgeError> {
    let bridge = state.inner().clone();
    let supervisor = Arc::clone(supervisor.inner());
    tauri::async_runtime::spawn_blocking(move || bridge.recovery_bundle(&supervisor))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

// A daemon can have an outbound before the provider applies its routes.
// -2 denotes a connection outside this host's native session.
fn reconcile_native_session(status: &mut StatusResponse, native: i32) {
    match native {
        -2 | 1 => {}
        2 => status.state = "starting".into(),
        3 => status.state = "stopping".into(),
        _ => {
            status.state = "error".into();
            status.last_exit_reason = Some("The native VPN session is unavailable.".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use ordonnanz_control::daemon::{
        ApplyResponse, DaemonBackend, DnsFlushResponse, DnsStatusResponse, EventEntry, LogEntry,
        ProbeResponse, RouteResolveResponse, StatusResponse, UpRequest, serve_control_socket,
    };
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;

    #[test]
    fn native_session_does_not_report_active_during_transitions() {
        for (code, expected) in [
            (-2, "active"),
            (-1, "error"),
            (0, "error"),
            (1, "active"),
            (2, "starting"),
            (3, "stopping"),
        ] {
            let mut status = StatusResponse {
                state: "active".into(),
                ..StatusResponse::default()
            };
            reconcile_native_session(&mut status, code);
            assert_eq!(status.state, expected);
        }
    }

    #[cfg(unix)]
    #[derive(Default)]
    struct MockBackend {
        up_requests: std::sync::Mutex<Vec<UpRequest>>,
    }

    #[cfg(unix)]
    impl DaemonBackend for MockBackend {
        fn status(&self) -> Result<StatusResponse, DaemonError> {
            Ok(StatusResponse {
                state: "idle".to_string(),
                generation: 1,
                ..StatusResponse::default()
            })
        }
        fn up(&self, request: UpRequest) -> Result<StatusResponse, DaemonError> {
            if let Ok(mut requests) = self.up_requests.lock() {
                requests.push(request.clone());
            }
            if request.profile.as_deref() == Some("missing") {
                return Err(DaemonError::not_found("profile `missing` does not exist"));
            }
            Ok(StatusResponse {
                state: "active".to_string(),
                profile: request.profile,
                ..StatusResponse::default()
            })
        }
        fn down(&self, _request: DownRequest) -> Result<StatusResponse, DaemonError> {
            Ok(StatusResponse {
                state: "idle".to_string(),
                ..StatusResponse::default()
            })
        }
        fn apply(&self, request: ApplyRequest) -> Result<ApplyResponse, DaemonError> {
            Ok(ApplyResponse {
                valid: true,
                dry_run: request.dry_run,
                applied: !request.dry_run,
                generation: 2,
                diagnostics: Vec::new(),
                diff: vec!["initial configuration".to_string()],
            })
        }
        fn profiles(&self) -> Result<Vec<ProfileView>, DaemonError> {
            Ok(vec![ProfileView {
                name: "main".to_string(),
                path: "/tmp/main.ordn".to_string(),
                group: "local".to_string(),
                active: true,
                valid: true,
                outbound: Some("proxy".to_string()),
                error: None,
            }])
        }
        fn profile_groups(
            &self,
        ) -> Result<ordonnanz_control::daemon::ProfileGroupsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ProfileGroupsResponse { groups: Vec::new() })
        }
        fn create_profile_group(
            &self,
            _request: ordonnanz_control::daemon::ProfileGroupRequest,
        ) -> Result<ordonnanz_control::daemon::ProfileGroupsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ProfileGroupsResponse { groups: Vec::new() })
        }
        fn assign_profile_group(
            &self,
            profile: &str,
            request: ordonnanz_control::daemon::ProfileGroupRequest,
        ) -> Result<ProfileView, DaemonError> {
            Ok(ProfileView {
                name: profile.to_string(),
                path: format!("/tmp/{profile}.ordn"),
                group: request.name,
                active: false,
                valid: true,
                outbound: Some("proxy".to_string()),
                error: None,
            })
        }
        fn import_profile(
            &self,
            request: ordonnanz_control::daemon::ImportRequest,
        ) -> Result<ordonnanz_control::daemon::ImportResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ImportResponse {
                valid: true,
                name: Some(request.name.unwrap_or_else(|| "imported".to_string())),
                path: Some("/tmp/imported.ordn".to_string()),
                tag: Some("proxy".to_string()),
                diagnostics: Vec::new(),
                losses: Vec::new(),
            })
        }
        fn check_profile_source(
            &self,
            request: ordonnanz_control::daemon::CheckRequest,
        ) -> Result<ordonnanz_control::daemon::CheckResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::CheckResponse {
                valid: !request.source.is_empty(),
                diagnostics: Vec::new(),
            })
        }
        fn update_profile(
            &self,
            name: &str,
            request: ordonnanz_control::daemon::UpdateProfileRequest,
        ) -> Result<ordonnanz_control::daemon::ImportResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ImportResponse {
                valid: !request.source.is_empty(),
                name: Some(name.to_string()),
                path: Some("/tmp/profile.ordn".to_string()),
                tag: Some("proxy".to_string()),
                diagnostics: Vec::new(),
                losses: Vec::new(),
            })
        }
        fn format_profile_source(
            &self,
            request: ordonnanz_control::daemon::FormatProfileRequest,
        ) -> Result<ordonnanz_control::daemon::FormatProfileResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::FormatProfileResponse {
                formatted: request.source,
                changed: false,
            })
        }
        fn export_profile(
            &self,
            name: &str,
            format: &str,
        ) -> Result<ordonnanz_control::daemon::ExportResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ExportResponse {
                name: name.to_string(),
                format: format.to_string(),
                content: String::new(),
            })
        }
        fn subscriptions(
            &self,
        ) -> Result<ordonnanz_control::daemon::SubscriptionListResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SubscriptionListResponse {
                subscriptions: Vec::new(),
            })
        }
        fn create_subscription(
            &self,
            request: ordonnanz_control::daemon::CreateSubscriptionRequest,
        ) -> Result<ordonnanz_control::daemon::SubscriptionView, DaemonError> {
            Ok(ordonnanz_control::daemon::SubscriptionView {
                name: request.name,
                url_hash: "sha256:00".to_string(),
                interval_secs: 3600,
                enabled: true,
                allow_private: false,
                filters: request.filters,
                status: "never_updated".to_string(),
                last_checked_at: None,
                last_revision: 0,
                profile_count: 0,
                profile_ids: Vec::new(),
                last_error: None,
            })
        }
        fn update_subscription(
            &self,
            name: &str,
            _request: ordonnanz_control::daemon::UpdateSubscriptionRequest,
        ) -> Result<ordonnanz_control::daemon::SubscriptionView, DaemonError> {
            Ok(ordonnanz_control::daemon::SubscriptionView {
                name: name.to_string(),
                url_hash: "sha256:00".to_string(),
                interval_secs: 3600,
                enabled: true,
                allow_private: false,
                filters: ordonnanz_control::daemon::SubscriptionFilters::default(),
                status: "never_updated".to_string(),
                last_checked_at: None,
                last_revision: 0,
                profile_count: 0,
                profile_ids: Vec::new(),
                last_error: None,
            })
        }
        fn delete_subscription(
            &self,
            _name: &str,
        ) -> Result<ordonnanz_control::daemon::SubscriptionListResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SubscriptionListResponse {
                subscriptions: Vec::new(),
            })
        }
        fn update_subscription_now(
            &self,
            name: &str,
        ) -> Result<ordonnanz_control::daemon::SubscriptionUpdateResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SubscriptionUpdateResponse {
                subscription: ordonnanz_control::daemon::SubscriptionView {
                    name: name.to_string(),
                    url_hash: "sha256:00".to_string(),
                    interval_secs: 3600,
                    enabled: true,
                    allow_private: false,
                    filters: ordonnanz_control::daemon::SubscriptionFilters::default(),
                    status: "unchanged".to_string(),
                    last_checked_at: Some(1),
                    last_revision: 0,
                    profile_count: 0,
                    profile_ids: Vec::new(),
                    last_error: None,
                },
                changed: false,
                added: Vec::new(),
                updated: Vec::new(),
                removed: Vec::new(),
                unchanged: Vec::new(),
            })
        }
        fn cancel_subscription_update(
            &self,
            _name: &str,
        ) -> Result<ordonnanz_control::daemon::SubscriptionCancelResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SubscriptionCancelResponse { cancelled: false })
        }
        fn settings(&self) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SettingsResponse {
                settings: ordonnanz_control::daemon::SettingsDocument::default(),
                capabilities: Vec::new(),
            })
        }
        fn update_settings(
            &self,
            settings: ordonnanz_control::daemon::SettingsDocument,
        ) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SettingsResponse {
                settings,
                capabilities: Vec::new(),
            })
        }
        fn reset_settings(
            &self,
        ) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SettingsResponse {
                settings: ordonnanz_control::daemon::SettingsDocument::default(),
                capabilities: Vec::new(),
            })
        }
        fn backup_settings(
            &self,
            _include_secrets: bool,
        ) -> Result<ordonnanz_control::daemon::SettingsBackup, DaemonError> {
            Ok(ordonnanz_control::daemon::SettingsBackup::default())
        }
        fn restore_settings(
            &self,
            backup: ordonnanz_control::daemon::SettingsBackup,
        ) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SettingsResponse {
                settings: backup.settings,
                capabilities: Vec::new(),
            })
        }
        fn settings_capabilities(
            &self,
        ) -> Result<ordonnanz_control::daemon::SettingsCapabilitiesResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::SettingsCapabilitiesResponse {
                capabilities: Vec::new(),
            })
        }
        fn traffic(&self) -> Result<ordonnanz_control::daemon::TrafficSnapshot, DaemonError> {
            Ok(ordonnanz_control::daemon::TrafficSnapshot {
                at: 1,
                bytes_up: 0,
                bytes_down: 0,
                session_bytes_up: 0,
                session_bytes_down: 0,
                active_connections: 0,
            })
        }
        fn connections(
            &self,
        ) -> Result<ordonnanz_control::daemon::ConnectionsResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ConnectionsResponse {
                connections: Vec::new(),
                total: 0,
                generation: 1,
                recent: Vec::new(),
                summary: Default::default(),
                apps: Vec::new(),
            })
        }
        fn tests(&self) -> Result<ordonnanz_control::daemon::TestListResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::TestListResponse {
                jobs: Vec::new(),
                concurrency: 4,
            })
        }
        fn create_test(
            &self,
            request: ordonnanz_control::daemon::TestRequest,
        ) -> Result<ordonnanz_control::daemon::TestJobView, DaemonError> {
            Ok(ordonnanz_control::daemon::TestJobView {
                id: 1,
                kind: request.kind,
                status: "queued".to_string(),
                created_at: 1,
                started_at: None,
                finished_at: None,
                result: None,
                error: None,
            })
        }
        fn test_job(&self, id: u64) -> Result<ordonnanz_control::daemon::TestJobView, DaemonError> {
            Ok(ordonnanz_control::daemon::TestJobView {
                id,
                kind: "url".to_string(),
                status: "unknown".to_string(),
                created_at: 1,
                started_at: None,
                finished_at: None,
                result: None,
                error: Some("no active tunnel outbound".to_string()),
            })
        }
        fn cancel_test(
            &self,
            id: u64,
        ) -> Result<ordonnanz_control::daemon::TestJobView, DaemonError> {
            Ok(ordonnanz_control::daemon::TestJobView {
                id,
                kind: "url".to_string(),
                status: "cancelled".to_string(),
                created_at: 1,
                started_at: None,
                finished_at: Some(1),
                result: None,
                error: Some("cancelled".to_string()),
            })
        }
        fn proxy_status(
            &self,
        ) -> Result<ordonnanz_control::daemon::ProxyStatusResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::ProxyStatusResponse {
                running: false,
                mode: "tun".to_string(),
                bind: None,
                port: None,
                protocols: vec!["http".to_string(), "socks5".to_string()],
                detail: "not running".to_string(),
            })
        }
        fn resolve_route(
            &self,
            query: ordonnanz_control::daemon::RouteResolveQuery,
        ) -> Result<RouteResolveResponse, DaemonError> {
            Ok(RouteResolveResponse {
                target: query.target,
                network: query.network,
                port: query.port,
                outbound: "proxy".to_string(),
                rule: Some(0),
                stage: "domain".to_string(),
                generation: 1,
            })
        }
        fn resolve_route_trace(
            &self,
            query: ordonnanz_control::daemon::RouteResolveQuery,
        ) -> Result<ordonnanz_control::daemon::RouteTraceResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::RouteTraceResponse {
                target: query.target,
                network: query.network,
                port: query.port,
                generation: 1,
                matches: Vec::new(),
                outbound: "proxy".to_string(),
                balancer: None,
                rule: Some(0),
                stage: "domain".to_string(),
                final_answer: false,
                candidates: 1,
                rules_checked: 1,
            })
        }
        fn dns_query(
            &self,
            request: ordonnanz_control::daemon::DnsQueryRequest,
        ) -> Result<ordonnanz_control::daemon::DnsQueryResponse, DaemonError> {
            Ok(ordonnanz_control::daemon::DnsQueryResponse {
                name: request.name,
                qtype: request.qtype.unwrap_or_else(|| "A".to_string()),
                status: "ok".to_string(),
                answers: vec!["192.0.2.1".to_string()],
                source: Some("upstream".to_string()),
                server: Some("test".to_string()),
                detail: None,
                cache_entries: 1,
                route_outbound: Some("proxy".to_string()),
                route_rule: None,
                route_stage: Some("final".to_string()),
                resolver_address: Some("udp://192.0.2.53:53".to_string()),
                resolver_path: Some("tunnel".to_string()),
                latency_ms: 3,
            })
        }
        fn dns_status(&self) -> Result<DnsStatusResponse, DaemonError> {
            Ok(DnsStatusResponse {
                mode: "captured-local".to_string(),
                servers: Vec::new(),
                final_server: None,
                cache_entries: 2,
                generation: 1,
                udp_dns_available: true,
                encrypted_dns_fallback: false,
                remote_preference: "auto".to_string(),
                local_preference: "system".to_string(),
                resolver_options: Vec::new(),
                local_server: None,
                remote_server: None,
                rules: Vec::new(),
            })
        }
        fn dns_flush(&self) -> Result<DnsFlushResponse, DaemonError> {
            Ok(DnsFlushResponse { entries_dropped: 2 })
        }
        fn probe(&self, request: ProbeRequest) -> Result<ProbeResponse, DaemonError> {
            Ok(ProbeResponse {
                timeout_secs: request.timeout_secs.unwrap_or(3),
                probes: Vec::new(),
            })
        }
        fn logs(&self, _follow: bool, _since: Option<usize>) -> Result<Vec<LogEntry>, DaemonError> {
            Ok(vec![LogEntry {
                at: 1,
                level: "info".to_string(),
                message: "ready".to_string(),
            }])
        }
        fn routing_logs(&self, _since: Option<usize>) -> Result<Vec<RoutingLogEntry>, DaemonError> {
            Ok(vec![RoutingLogEntry {
                at: 1,
                level: "info".to_string(),
                category: "inbound".to_string(),
                message: "inbound/mixed[mixed-in]: inbound connection from 127.0.0.1:1".to_string(),
            }])
        }
        fn events(&self) -> Result<Vec<EventEntry>, DaemonError> {
            Ok(vec![EventEntry {
                at: 1,
                kind: "up".to_string(),
                detail: "profile=main".to_string(),
            }])
        }
    }

    fn temp_socket(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ordonnanz-desktop-bridge-{}-{name}.sock",
            std::process::id()
        ))
    }

    #[cfg(unix)]
    fn start_daemon(name: &str) -> (PathBuf, Arc<MockBackend>) {
        let path = temp_socket(name);
        let _ = std::fs::remove_file(&path);
        let backend = Arc::new(MockBackend::default());
        let daemon = Arc::clone(&backend) as Arc<dyn DaemonBackend>;
        let thread_path = path.clone();
        std::thread::spawn(move || {
            let _ = serve_control_socket(&thread_path, daemon);
        });
        for _ in 0..100 {
            if path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        (path, backend)
    }

    #[cfg(unix)]
    #[test]
    fn bridge_commands_cover_existing_daemon_endpoints_and_error_envelopes() {
        let (path, backend) = start_daemon("commands");
        let bridge = DesktopBridge::new(path);
        let status = bridge.status().expect("status");
        assert_eq!(status.state, "idle");
        assert_eq!(bridge.profiles().expect("profiles")[0].name, "main");
        let up = bridge.up(Some("work".to_string())).expect("up");
        assert_eq!(up.profile.as_deref(), Some("work"));
        let missing = bridge.up(Some("missing".to_string())).expect_err("missing");
        assert_eq!(missing.code, "ENOENT");
        assert_eq!(missing.kind, "api");
        assert_eq!(missing.exit, 1);
        let captured = backend.up_requests.lock().expect("captured up requests");
        assert_eq!(captured.len(), 2);
        for request in captured.iter() {
            assert_eq!(request.auto_recovery, Some(true));
            assert!(
                request
                    .recovery_chain
                    .as_deref()
                    .is_some_and(|chain| chain.starts_with("desktop-") && chain.len() > 8)
            );
        }
        assert_ne!(captured[0].recovery_chain, captured[1].recovery_chain);
        drop(captured);
        let route = bridge
            .resolve_route("example.com".to_string(), "tcp".to_string(), 443)
            .expect("route");
        assert_eq!(route.outbound, "proxy");
        assert_eq!(bridge.dns_status().expect("dns").cache_entries, 2);
        assert_eq!(bridge.dns_flush().expect("flush").entries_dropped, 2);
        assert_eq!(bridge.probe(Some(5)).expect("probe").timeout_secs, 5);
        assert_eq!(bridge.logs(false, None).expect("logs")[0].message, "ready");
        assert_eq!(
            bridge.routing_logs(None).expect("routing logs")[0].category,
            "inbound"
        );
        assert_eq!(bridge.events().expect("events")[0].kind, "up");
        let applied = bridge
            .apply(serde_json::json!({"config_version": 1}), true)
            .expect("apply");
        assert!(applied.dry_run && !applied.applied);
        assert_eq!(
            bridge
                .execute(BridgeCommand::Status, None)
                .expect("dispatch"),
            BridgeResponse::Status(StatusResponse {
                state: "idle".to_string(),
                generation: 1,
                ..StatusResponse::default()
            })
        );
        assert_eq!(
            bridge
                .resolve_route("x".to_string(), "sctp".to_string(), 1)
                .expect_err("bad network")
                .code,
            "EINVAL"
        );
    }

    #[cfg(windows)]
    #[test]
    fn default_endpoint_uses_the_windows_user_pipe() {
        assert_eq!(
            default_control_socket(None, None, None),
            PathBuf::from(r"\\.\pipe\ordonnanz-control-default")
        );
        assert_eq!(
            default_control_endpoint(
                None,
                None,
                None,
                Some("EXAMPLE".into()),
                Some("Tester".into()),
            ),
            PathBuf::from(r"\\.\pipe\ordonnanz-control-example_tester")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn default_socket_matches_the_daemon_runtime_fallback() {
        assert_eq!(
            default_control_socket(
                Some(PathBuf::from("/run/user/501")),
                Some(PathBuf::from("/state")),
                Some(PathBuf::from("/Users/tester")),
            ),
            PathBuf::from("/run/user/501/ordonnanz/control.sock")
        );
        assert_eq!(
            default_control_socket(
                None,
                Some(PathBuf::from("/state")),
                Some(PathBuf::from("/Users/tester")),
            ),
            PathBuf::from("/state/ordonnanz/run/control.sock")
        );
        assert_eq!(
            default_control_socket(None, None, Some(PathBuf::from("/Users/tester"))),
            PathBuf::from("/Users/tester/.local/state/ordonnanz/run/control.sock")
        );
        assert_eq!(
            default_control_socket(None, None, None),
            PathBuf::from("/tmp/ordonnanz/run/control.sock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn unavailable_daemon_reports_managed_core_start_failure() {
        let path = temp_socket("managed-missing");
        let _ = std::fs::remove_file(&path);
        let missing = path.with_extension("missing-ordonnanzd");
        let supervisor = Arc::new(crate::core::CoreSupervisor::new(
            path.clone(),
            Some(missing),
        ));
        let bridge = DesktopBridge::new(path).with_supervisor(supervisor);
        let error = bridge.status().expect_err("unavailable");
        assert_eq!(error.code, "EUNAVAILABLE");
        assert!(error.message.contains("not found"));
        assert!(
            error
                .hint
                .is_some_and(|hint| hint.contains("managed ordonnanzd core"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn unavailable_daemon_and_timeout_map_to_structured_errors() {
        let path = temp_socket("unavailable");
        let _ = std::fs::remove_file(&path);
        let error = DesktopBridge::new(path).status().expect_err("unavailable");
        assert_eq!(error.kind, "unavailable");
        assert_eq!(error.code, "EUNAVAILABLE");
        assert_eq!(error.exit, 69);
        assert!(
            error
                .hint
                .is_some_and(|hint| hint.contains("ordonnanzd serve"))
        );

        let slow = temp_socket("slow");
        let _ = std::fs::remove_file(&slow);
        let listener = UnixListener::bind(&slow).expect("fake daemon binds");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 64];
                let _ = std::io::Read::read(&mut stream, &mut buffer);
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let bridge = DesktopBridge::with_timeout(slow, Duration::from_millis(20));
        let timeout = bridge.status().expect_err("timeout");
        assert_eq!(timeout.kind, "timeout");
        assert_eq!(timeout.code, "ETIMEDOUT");
        assert_eq!(timeout.exit, 1);
    }

    #[test]
    fn stop_invalidates_a_queued_start_even_if_the_core_disappears() {
        let bridge = DesktopBridge::new(temp_socket("lost-core"));
        let generation = bridge.stop_generation.load(Ordering::SeqCst);
        let queued = bridge.clone();
        assert!(bridge.down(true).is_err());
        let error = queued.up_with(None, generation, None).unwrap_err();
        assert_eq!(error.code, "ECANCELLED");
    }

    #[test]
    fn cancelled_bridge_call_returns_ecancelled_before_transport() {
        let flag = CancelFlag::new();
        flag.cancel();
        let bridge = DesktopBridge::new(temp_socket("cancelled"));
        let error = bridge
            .execute(BridgeCommand::Status, Some(&flag))
            .expect_err("cancelled call");
        assert_eq!(error.kind, "cancelled");
        assert_eq!(error.code, "ECANCELLED");
        assert_eq!(error.exit, 1);
    }

    #[test]
    fn mach_service_name_is_a_child_of_the_shared_app_group() {
        assert_eq!(NE_MACH_SERVICE, "group.org.ordonnanz.desktop.packet-tunnel");
    }
}

/// Native Network Extension activation state exposed to the Permissions page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeExtensionStatus {
    /// Numeric state: 0 idle, 1 requesting, 2 needs approval, 3 activated, 4 failed, 5 deactivating.
    pub code: u32,
    /// Stable state label.
    pub state: String,
    /// Bounded status/error message.
    pub message: String,
}

fn native_extension_status_snapshot() -> NativeExtensionStatus {
    let (code, message) = ne_host::extension_status();
    let state = match code {
        1 => "requesting",
        2 => "needs_approval",
        3 => "activated",
        4 => "failed",
        5 => "deactivating",
        _ => "idle",
    };
    NativeExtensionStatus {
        code: u32::try_from(code.max(0)).unwrap_or(0),
        state: state.to_string(),
        message: message.chars().take(240).collect(),
    }
}

/// Tauri command: read native Network Extension activation state.
#[tauri::command]
pub async fn native_extension_status() -> Result<NativeExtensionStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(native_extension_status_snapshot)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))
}

/// Tauri command: list the user's codesigning identities for the signing helper.
#[tauri::command]
pub async fn native_signing_identities() -> Result<Vec<crate::signing::SigningIdentity>, BridgeError>
{
    tauri::async_runtime::spawn_blocking(crate::signing::list_signing_identities)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
        .map_err(|message| BridgeError::transport("api", "ESIGN", message, 1))
}

/// Tauri command: detect local identities and matching provisioning profiles.
#[tauri::command]
pub async fn native_signing_setup() -> Result<crate::signing::SigningSetup, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::signing::scan_signing_setup)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
        .map_err(|message| BridgeError::transport("api", "ESIGN", message, 1))
}

/// Tauri command: open an allowlisted signing-guide destination.
#[tauri::command]
pub async fn native_open_signing_target(target: String) -> Result<(), BridgeError> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::signing::open_signing_helper_target(&target)
            .map_err(|message| BridgeError::transport("api", "ESIGN", message, 1))
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: sign a staged copy of this app with the user's credentials and relaunch.
#[tauri::command]
pub async fn native_sign_and_relaunch(
    request: crate::signing::SignRequest,
) -> Result<crate::signing::SigningResult, BridgeError> {
    tauri::async_runtime::spawn_blocking(move || crate::signing::sign_and_relaunch(&request))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
        .map_err(|message| BridgeError::transport("api", "ESIGN", message, 1))
}

/// Tauri command: read the native Windows helper service state.
#[tauri::command]
pub async fn windows_helper_status()
-> Result<crate::windows_elevation::WindowsHelperStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::windows_elevation::status)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: install the Windows helper service using the native UAC elevation prompt.
#[tauri::command]
pub async fn windows_helper_install() -> Result<String, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::windows_elevation::install)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: start the installed Windows helper service using native elevation if needed.
#[tauri::command]
pub async fn windows_helper_start() -> Result<String, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::windows_elevation::start)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: choose and import a custom widget background image (widget only).
#[tauri::command]
pub async fn native_choose_widget_icon() -> Result<bool, BridgeError> {
    #[cfg(not(target_os = "macos"))]
    {
        Err(BridgeError::transport(
            "api",
            "EICON",
            "custom widget images are only available on macOS",
            1,
        ))
    }
    #[cfg(target_os = "macos")]
    {
        tauri::async_runtime::spawn_blocking(|| {
            let Some(path) = ne_host::pick_image_file("Choose a widget background image")
                .map_err(|message| BridgeError::transport("api", "EPICK", message, 1))?
            else {
                return Ok(false);
            };
            crate::native_surfaces::import_custom_widget_icon(std::path::Path::new(&path))
                .map_err(|message| BridgeError::transport("api", "EICON", message, 1))?;
            Ok(true)
        })
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
    }
}

/// Tauri command: show the native file picker for a provisioning profile.
#[tauri::command]
pub async fn native_pick_provisioning_profile(
    prompt: String,
) -> Result<Option<String>, BridgeError> {
    tauri::async_runtime::spawn_blocking(move || {
        ne_host::pick_provisioning_profile(&prompt)
            .map_err(|message| BridgeError::transport("api", "EPICK", message, 1))
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: open System Settings at the Network Extensions approval pane.
#[tauri::command]
pub async fn native_open_system_settings() -> Result<(), BridgeError> {
    tauri::async_runtime::spawn_blocking(|| {
        ne_host::open_system_settings()
            .map_err(|message| BridgeError::transport("api", "ENE", message, 1))
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: install or update the persistent macOS TUN helper once.
#[tauri::command]
pub async fn native_install_tun_helper(
    state: tauri::State<'_, DesktopBridge>,
) -> Result<String, BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let socket = crate::macos_tun::helper_socket_path(bridge.client.socket());
        let _transition = bridge.transition.try_lock().map_err(|_| {
            BridgeError::transport("api", "EBUSY", "Connection change in progress", 1)
        })?;
        let status = bridge.status()?;
        if !matches!(status.state.as_str(), "idle" | "error") || status.profile_switch_guard == Some(true) {
            return Err(BridgeError::invalid("Disconnect before repairing the TUN helper."));
        }
        crate::macos_tun::ensure_helper_running(&socket, true)
            .map_err(|message| BridgeError::transport("auth", "EAUTH", message, 77))?;
        Ok("The privileged TUN helper is installed and running in the background. Future connections reuse it without asking for administrator authorization.".to_string())
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: remove one explicitly selected scoped IPv6 default on macOS.
#[tauri::command]
pub async fn native_remove_scoped_ipv6_route(
    state: tauri::State<'_, DesktopBridge>,
    interface: String,
    gateway: String,
) -> Result<(), BridgeError> {
    #[cfg(target_os = "macos")]
    {
        let bridge = state.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            let _transition = bridge
                .transition
                .try_lock()
                .map_err(|_| BridgeError::invalid("Wait for the connection change to finish."))?;
            let status = bridge.run_with(None, |client| client.status())?;
            if !matches!(status.state.as_str(), "idle" | "error")
                || status.reconnect_pending == Some(true)
                || matches!(ne_host::session_state(true), 1..=3)
            {
                return Err(BridgeError::invalid(
                    "Disconnect ordonnanz before removing a route.",
                ));
            }
            crate::macos_route_cleanup::remove_scoped_default(&interface, &gateway)
                .map_err(|message| BridgeError::transport("api", "EROUTE", message, 1))
        })
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (state, interface, gateway);
        Err(BridgeError::invalid(
            "Scoped tunnel route removal is available on macOS.",
        ))
    }
}

/// Tauri command: trigger the macOS Local Network privacy prompt for TUN mode.
#[tauri::command]
pub async fn native_request_local_network_permission() -> Result<(), BridgeError> {
    tauri::async_runtime::spawn_blocking(|| {
        crate::macos_tun::request_local_network_permission();
        Ok(())
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: open System Settings at Privacy & Security > Local Network.
#[tauri::command]
pub async fn native_open_local_network_settings() -> Result<(), BridgeError> {
    tauri::async_runtime::spawn_blocking(|| {
        crate::macos_tun::open_local_network_settings()
            .map_err(|message| BridgeError::transport("api", "ELOCAL", message, 1))
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: request activation of the embedded system extension.
#[tauri::command]
pub async fn native_extension_activate() -> Result<NativeExtensionStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(|| {
        ne_host::extension_activate()
            .map_err(|message| BridgeError::transport("api", "ENE", message, 1))?;
        Ok(native_extension_status_snapshot())
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: request deactivation of the embedded system extension.
#[tauri::command]
pub async fn native_extension_deactivate() -> Result<NativeExtensionStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(|| {
        ne_host::extension_deactivate()
            .map_err(|message| BridgeError::transport("api", "ENE", message, 1))?;
        Ok(native_extension_status_snapshot())
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: save/update a native macOS VPN profile configuration.
#[tauri::command]
pub async fn native_profile_install(
    state: tauri::State<'_, DesktopBridge>,
    profile: Option<String>,
    wifi_on_demand: Option<bool>,
) -> Result<(), BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        bridge.native_install_profile(profile, wifi_on_demand.unwrap_or(false))
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: remove a native macOS VPN profile configuration.
#[tauri::command]
pub async fn native_profile_remove(
    state: tauri::State<'_, DesktopBridge>,
    profile: Option<String>,
) -> Result<(), BridgeError> {
    let bridge = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || bridge.native_remove_profile(profile))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
}

/// Tauri command: report per-user core installation, manual and PATH status.
#[tauri::command]
pub async fn core_install_status() -> Result<crate::core_install::CoreInstallStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::core_install::status)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))
}

/// Tauri command: install the bundled core binaries, manual pages and documentation.
#[tauri::command]
pub async fn core_install_core() -> Result<crate::core_install::CoreInstallStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::core_install::install)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
        .map_err(|message| BridgeError::transport("api", "ECORE", message, 1))
}

/// Tauri command: remove the per-user core installation and its managed PATH entries.
#[tauri::command]
pub async fn core_uninstall_core() -> Result<crate::core_install::CoreInstallStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(crate::core_install::uninstall)
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
        .map_err(|message| BridgeError::transport("api", "ECORE", message, 1))
}

/// Tauri command: expose the installed core directory on PATH for the chosen shell/profile.
#[tauri::command]
pub async fn core_configure_path(
    shell: Option<String>,
) -> Result<crate::core_install::CoreInstallStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::core_install::configure_path(shell.as_deref())
    })
    .await
    .map_err(|error| BridgeError::internal(error.to_string()))?
    .map_err(|message| BridgeError::transport("api", "ECORE", message, 1))
}

/// Tauri command: remove the Ordonnanz PATH entry from the selected shell profile.
#[tauri::command]
pub async fn core_remove_path(
    shell: String,
) -> Result<crate::core_install::CoreInstallStatus, BridgeError> {
    tauri::async_runtime::spawn_blocking(move || crate::core_install::remove_path(&shell))
        .await
        .map_err(|error| BridgeError::internal(error.to_string()))?
        .map_err(|message| BridgeError::transport("api", "ECORE", message, 1))
}
