//! The daemon's local control socket backend.
//!
//! State is owned under one mutex: active runtime snapshot, DNS config, `ProfileStore`,
//! subscription groups, applied configuration, persisted `EventLog`, logs/events and
//! metrics. State is written atomically to `daemon-state.json` (mode `0600`) and recovered
//! at startup, including rebuilding the active runtime from its profile file. Profile names
//! and outbound tags are logged; credentials never are.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod service_tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ordonnanz_client_core::connector::{OutboundConfig, connect_outbound, connect_outbound_udp};
use ordonnanz_client_core::dns_server::{
    OutboundDnsUpstream, SplitDnsUpstream, probe_encrypted_dns_endpoint,
};
use ordonnanz_client_core::outbound::{OutboundError, OutboundIo, secure_https_stream_with_policy};

use ordonnanz_client_core::probes::stun_binding_through_outbound;
use ordonnanz_client_core::subscriptions::{
    Provider, ProviderReply, SubscriptionError, parse_feed,
};
use ordonnanz_client_core::{
    ENGINE, Profile, ProfileOrigin, ProfileOutbound, ProfileStore, Runtime, SubscriptionGroup,
};
use ordonnanz_config::{
    Loss, LossSeverity, RootConfig, RouteConfig, Severity, check_str, export_share_link,
    format_source, import_share_link,
};
use ordonnanz_control::daemon::{
    ApplyRequest, ApplyResponse, BypassCatalogResponse, BypassJobView, BypassResolveRequest,
    BypassResolveResponse, CapabilityView, CheckRequest, CheckResponse, ConnectionsResponse,
    CreateSubscriptionRequest, CustomApp, CustomAppAction, CustomAppRoute, CustomDestinationRule,
    DaemonBackend, DaemonError, DiagnosticView, DnsEndpointProbeView, DnsFlushResponse,
    DnsPreferencesRequest, DnsProbeRequest, DnsProbeResponse, DnsQueryRequest, DnsQueryResponse,
    DnsResolverOptionView, DnsRuleView, DnsServerView, DnsStatusResponse, DownRequest, EventEntry,
    ExportResponse, FormatProfileRequest, FormatProfileResponse, ImportFromClientRequest,
    ImportFromClientResponse, ImportRequest, ImportResponse, ImportSourcesResponse,
    LogClearResponse, LogEntry, LossView, NetworkMapResponse, OutboundTestRequest,
    OutboundTestResponse, OutboundTlsStatus, ProbeRequest, ProbeResponse, ProfileGroupRequest,
    ProfileGroupView, ProfileGroupsResponse, ProfileLinkPreview, ProfileTestPath, ProfileView,
    ProxyStatusResponse, RouteResolveQuery, RouteResolveResponse, RouteTraceMatchView,
    RouteTraceResponse, RoutingConfigResponse, RoutingLogEntry, SecurityTipUpdate,
    ServiceResultView, SettingsBackup, SettingsCapabilitiesResponse, SettingsDocument,
    SettingsResponse, StatusResponse, SubscriptionCancelResponse, SubscriptionFilters,
    SubscriptionListResponse, SubscriptionUpdateResponse, SubscriptionView,
    SystemMonitoringResponse, TestJobView, TestListResponse, TestRequest, TestResultView,
    TlsKeyExchangeStatus, TrafficPrioritySettings, TrafficSnapshot, TrafficUsageResponse,
    UpRequest, UpdateProfileRequest, UpdateSubscriptionRequest, serve_control_socket,
};
use ordonnanz_control::recovery::{
    PreflightReport, RecoveryConfirmRequest, RecoveryMode, RecoveryOutcome,
    RecoveryPreflightRequest, RecoveryReport, RecoveryStateView, RecoveryStatusResponse,
    RecoveryTrigger,
};
use ordonnanz_core::crypto::{HashAlgorithm, hash as crypto_hash};
use ordonnanz_core::{Host, Target};
use ordonnanz_dns::{
    AnswerSource, DnsError, DnsPreferences, LOCAL_DNS_PRESETS, Pipeline, PipelineConfig, Question,
    REMOTE_DNS_PRESETS, RecordType, RouteDisposition, Server, is_encrypted_dns_address,
    normalize_local_dns_preference, normalize_remote_dns_preference, server_path_label,
};
use ordonnanz_observe::{Event, EventLog, FlowSpan, MetricSample, MetricsRegistry};
use ordonnanz_route::{Network, Query, TraceResult, TraceStage};
use ordonnanz_transport::tls::{TlsError, TlsKeyExchange};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::local_proxy::{LocalProxyHandle, routed_dialer, start_local_proxy_with_ledger};
use crate::profile::{
    DaemonProfile, load_profile, load_profile_with_options_and_dns, resolve_outbound_server,
};
use crate::profile_test_path::{TestEgress, TestRelay};
use crate::recovery::classify::FailureContext;
use crate::recovery::engine::{
    HelperSocketRunner, RecoveryEngine, apply_confirmed_repair, current_platform, probe_snapshot,
};
use crate::recovery::preflight::evaluate_preflight;
use crate::reload::runtime_from_parts;
use crate::routing_log::{MAX_ROUTING_LOG_ENTRIES, RoutingLogSink, RoutingLogStore};
use crate::subscription_feed::{
    materialize_profile_config, normalize_subscription_body, profile_config, remove_profile_config,
    remove_subscription_configs, subscription_profile_path,
};
use crate::traffic::{ConnectionSink, PersistedTraffic, TrafficCounters, TrafficSink};
use crate::{ServeArgs, UpArgs};

#[cfg(target_os = "linux")]
use ordonnanz_platform::linux::network::TRANSPORT_MARK;

const STATE_SCHEMA: u32 = 1;
const STATE_FILE_NAME: &str = "daemon-state.json";
const CORRUPT_BACKUP_NAME: &str = "daemon-state.corrupt.json";
const RECOVERY_REPORT_FILE: &str = "recovery-report.json";
const MAX_LOG_ENTRIES: usize = 500;
const MAX_SUBSCRIPTION_BYTES: usize = 2 * 1024 * 1024;
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SUBSCRIPTION_INTERVAL: u64 = 3600;
const MIN_SUBSCRIPTION_INTERVAL: u64 = 60;
const MAX_SUBSCRIPTION_INTERVAL: u64 = 604_800;

const OPTIMIZER_SESSION: &str = "optimizer";

/// Auto's category combination used as the initial Custom Auto selection.
fn default_optimizer_auto_categories() -> BTreeSet<String> {
    ["communication", "social", "ai", "development", "streaming"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn proxy_environment_from_process() -> ordonnanz_platform::network_map::ProxyEnvironment {
    let read = |names: &[&str]| {
        names.iter().find_map(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
    };
    ordonnanz_platform::network_map::ProxyEnvironment {
        http_proxy: read(&["http_proxy", "HTTP_PROXY"]),
        https_proxy: read(&["https_proxy", "HTTPS_PROXY"]),
        all_proxy: read(&["all_proxy", "ALL_PROXY"]),
        no_proxy: read(&["no_proxy", "NO_PROXY"]),
    }
}

fn mode_is_optimizer(mode: &str) -> bool {
    mode == OPTIMIZER_SESSION
}

fn mode_uses_tun(mode: &str) -> bool {
    matches!(
        mode,
        "tun" | "tun+system-proxy" | "tun+local-proxy" | "optimizer" | "native"
    )
}

fn mode_uses_local_proxy(mode: &str) -> bool {
    matches!(
        mode,
        "local-proxy" | "system-proxy" | "tun+local-proxy" | "tun+system-proxy"
    )
}

fn mode_uses_os_proxy(mode: &str) -> bool {
    matches!(mode, "system-proxy" | "tun+system-proxy")
}

fn mode_change_requires_disconnect(previous: &str, next: &str) -> bool {
    mode_uses_tun(previous) != mode_uses_tun(next)
        || mode_is_optimizer(previous) != mode_is_optimizer(next)
}

const METRIC_STATE_TRANSITIONS: &str = "ordennanz_daemon_state_transitions_total";
const METRIC_CONFIG_APPLIES: &str = "ordennanz_daemon_config_applies_total";
const METRIC_PROFILE_SWITCHES: &str = "ordennanz_daemon_profile_switches_total";
const METRIC_ACTIVE: &str = "ordennanz_daemon_active";
const METRIC_GENERATION: &str = "ordennanz_daemon_generation";
const METRIC_CONFIG_GENERATION: &str = "ordennanz_daemon_config_generation";
const METRIC_PROFILES: &str = "ordennanz_daemon_profiles";
const METRIC_EVENTS: &str = "ordennanz_daemon_events";
const METRIC_BYTES_UP: &str = "ordennanz_daemon_bytes_up";
const METRIC_BYTES_DOWN: &str = "ordennanz_daemon_bytes_down";

#[cfg(target_os = "linux")]
type PlatformTunnel = crate::driver::RunningTunnel;
#[cfg(target_os = "macos")]
type PlatformTunnel = crate::driver_macos::RunningTunnel;
#[cfg(target_os = "windows")]
type PlatformTunnel = crate::driver_windows::RunningTunnel;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct PlatformTunnel;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl PlatformTunnel {
    fn stop_checked(self) -> Result<()> {
        Ok(())
    }
}

/// Keep control-plane and local-proxy dials on Linux TUN out of the tunnel's policy route.
///
/// The tunnel routes all unmarked traffic into the TUN device while marked transport sockets
/// look up the physical `main` table. Control requests (network tests, DNS queries, local
/// proxy) must use the same marked transport as the tunnel dialer after the TUN session and
/// helper socket marker are active.
fn mark_tunnel_outbound(outbound: &mut OutboundConfig, tunnel_started: bool) {
    #[cfg(target_os = "linux")]
    {
        if tunnel_started {
            outbound.set_mark(Some(TRANSPORT_MARK));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (outbound, tunnel_started);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn reconnect_wait_error(error: &anyhow::Error) -> Option<DaemonError> {
    error
        .is::<crate::driver_session::ReconnectNetworkPending>()
        .then(|| DaemonError::new("ENETWAIT", error.to_string(), None, 3))
}

fn start_platform_tunnel(
    args: &UpArgs,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    options: crate::driver_session::SessionOptions,
) -> Result<PlatformTunnel, DaemonError> {
    #[cfg(target_os = "linux")]
    {
        crate::driver::start_session(args, options).map_err(|error| {
            if let Some(waiting) = reconnect_wait_error(&error) {
                return waiting;
            }
            DaemonError::new(
                "ETUNNEL",
                redact(&format!("{error:#}")),
                Some("check the helper authorization, firewall permits and probe endpoints"),
                3,
            )
        })
    }
    #[cfg(target_os = "macos")]
    {
        crate::driver_macos::start_session(args, options).map_err(|error| {
            if error.is::<crate::driver_session::TunnelCleanupPending>() {
                return pending_tunnel_cleanup();
            }
            if let Some(waiting) = reconnect_wait_error(&error) {
                return waiting;
            }
            let message = redact(&format!("{error:#}"));
            let hint = macos_tunnel_error_hint(&message);
            DaemonError::new("ETUNNEL", message, Some(hint), 3)
        })
    }
    #[cfg(target_os = "windows")]
    {
        crate::driver_windows::start_session(args, options).map_err(|error| {
            if let Some(waiting) = reconnect_wait_error(&error) {
                return waiting;
            }
            let message = redact(&format!("{error:#}"));
            let hint = windows_tunnel_error_hint(&message);
            DaemonError::new("ETUNNEL", message, Some(hint), 3)
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = args;
        Err(DaemonError::new(
            "ETUNNEL",
            "TUN helper lifecycle is not implemented on this platform; use system-proxy mode",
            None,
            4,
        ))
    }
}

#[cfg(target_os = "windows")]
fn windows_tunnel_error_hint(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("owner") {
        "install and start the Windows helper service once with administrator approval, then reconnect"
    } else if lower.contains("cannot connect to helper") || lower.contains("helper pipe") {
        "the Windows helper service is not reachable; start `ordonnanz-helper` and check the configured helper pipe"
    } else if lower.contains("wintun") {
        "verify the signed Wintun DLL path configured for the helper service and reconnect"
    } else if lower.contains("probe") || lower.contains("not connected") {
        "the leak probes did not pass; the helper tore the tunnel down and restored the network state"
    } else {
        "check the Windows helper service status and reconnect"
    }
}

#[cfg(target_os = "macos")]
fn macos_tunnel_error_hint(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("authorize") {
        "open Permissions and authorize the privileged utun helper, then reconnect"
    } else if lower.contains("cannot connect to helper") {
        "the privileged utun helper is not running; reconnect so the desktop app can start it"
    } else if lower.contains("cannot resolve") {
        "the server name could not be resolved; check internet/DNS and the profile server address"
    } else if lower.contains("tunnel dns check failed") {
        "check the profile DNS resolver under Routing Core → DNS"
    } else if lower.contains("vpn server connection timed out") {
        "the VPN endpoint did not answer on the current network"
    } else if lower.contains("no default route") || lower.contains("default route") {
        "no active network path; check Wi-Fi or Ethernet and reconnect"
    } else if lower.contains("pfctl") || lower.contains("pf ") || lower.contains("firewall") {
        "the helper could not apply firewall rules; disconnect other VPNs and retry"
    } else if lower.contains("route") {
        "the helper could not install the tunnel route; check your network and retry"
    } else {
        "check helper authorization, macOS route/DNS permissions and network connectivity"
    }
}

#[cfg(target_os = "macos")]
struct OsProxy {
    inner: ordonnanz_platform::macos::MacosSystemProxy,
}

#[cfg(target_os = "macos")]
impl OsProxy {
    fn enable(port: u16, _state_dir: &Path) -> Result<Self, DaemonError> {
        let inner = ordonnanz_platform::macos::MacosSystemProxy::new();
        inner.enable("127.0.0.1", port).map_err(|error| {
            DaemonError::new(
                "ESYSPROXY",
                format!("cannot configure macOS system proxy: {error}"),
                Some("check networksetup permissions and network services"),
                1,
            )
        })?;
        Ok(Self { inner })
    }

    fn disable(self) {
        let _ = self.inner.disable();
    }
}

#[cfg(target_os = "linux")]
fn linux_desktop_session() -> ordonnanz_platform::linux_system_proxy::DesktopSession {
    ordonnanz_platform::linux_system_proxy::DesktopSession {
        current_desktop: std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|value| !value.trim().is_empty()),
    }
}

#[cfg(target_os = "linux")]
struct OsProxy {
    inner: ordonnanz_platform::linux_system_proxy::LinuxSystemProxy,
}

#[cfg(target_os = "linux")]
impl OsProxy {
    fn enable(port: u16, state_dir: &Path) -> Result<Self, DaemonError> {
        let mut inner = ordonnanz_platform::linux_system_proxy::LinuxSystemProxy::new(
            state_dir.to_path_buf(),
            linux_desktop_session(),
        );
        inner.enable("127.0.0.1", port).map_err(|error| {
            DaemonError::new(
                "ESYSPROXY",
                format!("cannot configure Linux system proxy: {error}"),
                Some("use a runtime-detected GNOME or KDE Plasma session, or local-proxy mode on other desktops/headless sessions"),
                1,
            )
        })?;
        Ok(Self { inner })
    }

    fn disable(mut self) {
        if let Err(error) = self.inner.disable() {
            eprintln!(
                "ordonnanzd: Linux system proxy restore failed: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
        }
    }
}

#[cfg(target_os = "windows")]
struct OsProxy {
    inner: ordonnanz_platform::windows_system_proxy::WindowsSystemProxy,
}

#[cfg(target_os = "windows")]
impl OsProxy {
    fn enable(port: u16, state_dir: &Path) -> Result<Self, DaemonError> {
        let mut inner = ordonnanz_platform::windows_system_proxy::WindowsSystemProxy::new(
            state_dir.to_path_buf(),
        );
        inner.enable("127.0.0.1", port).map_err(|error| {
            DaemonError::new(
                "ESYSPROXY",
                format!("cannot configure Windows system proxy: {error}"),
                Some("check per-user WinINET registration and machine-wide proxy policy; use local-proxy mode when system proxy is policy-managed"),
                1,
            )
        })?;
        Ok(Self { inner })
    }

    fn disable(mut self) {
        if let Err(error) = self.inner.disable() {
            eprintln!(
                "ordonnanzd: Windows system proxy restore failed: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
struct OsProxy;

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl OsProxy {
    fn enable(_port: u16, _state_dir: &Path) -> Result<Self, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "OS system-proxy integration is not implemented on this platform",
            None,
            4,
        ))
    }

    fn disable(self) {}
}

struct ControlState {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pending_domains: crate::tun_routing::downloads::Advisor,
    optimizer_direct_domains: BTreeSet<String>,
    optimizer_profile: ordonnanz_control::daemon::OptimizerProfile,
    game_preferences: BTreeMap<String, ordonnanz_control::daemon::GamePreference>,
    custom_apps: BTreeMap<String, ordonnanz_control::daemon::CustomApp>,
    traffic_priority: TrafficPrioritySettings,
    optimizer_auto_categories: BTreeSet<String>,
    cleanup_pending: bool,
    profile_switch_guard: bool,
    switch_endpoints: BTreeMap<(String, u16), std::net::SocketAddr>,
    attempt: u64,
    startup_stage: &'static str,
    startup_stage_started: Instant,
    status: StatusResponse,
    runtime: Option<Arc<Runtime>>,
    dns: Option<PipelineConfig>,
    dns_preferences: DnsPreferences,
    applied_config: Option<serde_json::Value>,
    bypass_route: Option<RouteConfig>,
    config_generation: u64,
    profiles: ProfileStore,
    profile_groups: Vec<String>,
    local_profile_groups: BTreeMap<String, String>,
    subscription_groups: Vec<SubscriptionGroup>,
    subscriptions: Vec<SubscriptionMeta>,
    subscription_cancels: HashMap<String, Arc<AtomicBool>>,
    event_log: EventLog,
    logs: Vec<LogEntry>,
    events: Vec<EventEntry>,
    settings: SettingsDocument,
    outbound: Option<OutboundConfig>,
    test_jobs: Vec<TestJob>,
    next_test_id: u64,
    bypass_jobs: BTreeMap<u64, BypassJobView>,
    next_bypass_job_id: u64,
    tunnel: Option<PlatformTunnel>,
    local_proxy: Option<LocalProxyHandle>,
    os_proxy: Option<OsProxy>,
}

impl ControlState {
    fn requires_hybrid_key_exchange(&self) -> bool {
        self.settings.requires_hybrid_key_exchange()
            || self
                .outbound
                .as_ref()
                .is_some_and(OutboundConfig::requires_hybrid_key_exchange)
    }
}

#[derive(Debug, Clone)]
struct TestJob {
    id: u64,
    request: TestRequest,
    connection_attempt: Option<u64>,
    status: String,
    created_at: i64,
    started_at: Option<i64>,
    finished_at: Option<i64>,
    result: Option<TestResultView>,
    error: Option<String>,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SubscriptionMeta {
    name: String,
    url: String,
    interval_secs: u64,
    enabled: bool,
    allow_private: bool,
    filters: SubscriptionFilters,
    status: String,
    last_checked_at: Option<i64>,
    last_revision: u64,
    last_error: Option<String>,
    created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    optimizer_direct_domains: BTreeSet<String>,
    #[serde(default)]
    optimizer_profile: ordonnanz_control::daemon::OptimizerProfile,
    #[serde(default)]
    game_preferences: BTreeMap<String, ordonnanz_control::daemon::GamePreference>,
    #[serde(default)]
    custom_apps: BTreeMap<String, ordonnanz_control::daemon::CustomApp>,
    #[serde(default)]
    traffic_priority: TrafficPrioritySettings,
    #[serde(default = "default_optimizer_auto_categories")]
    optimizer_auto_categories: BTreeSet<String>,
    #[serde(default)]
    profile_switch_guard: bool,
    #[serde(default)]
    cleanup_pending: bool,
    schema: u32,
    status: StatusResponse,
    profiles: ProfileStore,
    #[serde(default)]
    profile_groups: Vec<String>,
    #[serde(default)]
    local_profile_groups: BTreeMap<String, String>,
    #[serde(default)]
    subscription_groups: Vec<SubscriptionGroup>,
    #[serde(default)]
    subscriptions: Vec<SubscriptionMeta>,
    #[serde(default)]
    logs: Vec<LogEntry>,
    #[serde(default)]
    events: Vec<EventEntry>,
    #[serde(default)]
    routing_logs: Vec<RoutingLogEntry>,
    event_log: EventLog,
    #[serde(default)]
    config_generation: u64,
    #[serde(default)]
    applied_config: Option<serde_json::Value>,
    #[serde(default)]
    bypass_route: Option<RouteConfig>,
    #[serde(default)]
    metrics: Vec<MetricSample>,
    #[serde(default)]
    settings: SettingsDocument,
    #[serde(default)]
    dns_preferences: DnsPreferences,
    #[serde(default)]
    traffic: PersistedTraffic,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const MAX_AUTO_RECONNECT_ATTEMPTS: u32 = 5;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn reconnect_route_available() -> bool {
    #[cfg(target_os = "macos")]
    return ordonnanz_platform::macos::default_route_snapshot()
        .is_ok_and(|route| route.is_available());
    #[cfg(target_os = "windows")]
    {
        // A reconnect attempt resolves the endpoint on the current physical path and maps a
        // missing route/DNS failure to ENETWAIT. Avoid a blocking PowerShell route query on
        // the single health worker before every attempt.
        true
    }
    #[cfg(target_os = "linux")]
    {
        use ordonnanz_client_core::platform::Family;
        use ordonnanz_platform::linux::network::LinuxNetwork;
        let network = LinuxNetwork::new();
        [Family::V4, Family::V6].into_iter().any(|family| {
            network
                .default_route(family)
                .is_ok_and(|route| route.is_some())
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[derive(Debug, Clone)]
struct PendingReconnect {
    profile: String,
    reason: String,
    attempts: u32,
    next_attempt: Instant,
    waiting_offline: bool,
    network_failures: u32,
    recovery_chain: String,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    endpoints: Option<crate::driver_session::ReconnectEndpoints>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[derive(Debug, Default)]
struct ReconnectControl {
    pending: Option<PendingReconnect>,
    next_probe: Option<Instant>,
    probe_failures: u32,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn reconnect_backoff(attempts: u32) -> Duration {
    Duration::from_secs(match attempts {
        0 | 1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        _ => 15,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn connection_failure_detail(error: &DaemonError) -> String {
    match error.hint.as_deref() {
        Some(hint) => format!("{} — {hint}", error.message),
        None => error.message.clone(),
    }
}

#[derive(Clone)]
pub(crate) struct ControlBackend {
    profiles_dir: PathBuf,
    state_dir: PathBuf,
    state_path: PathBuf,
    state: Arc<Mutex<ControlState>>,
    metrics: Arc<MetricsRegistry>,
    test_condvar: Arc<Condvar>,
    tunnel_template: Option<UpArgs>,
    manage_os_proxy: bool,
    ne_ipc_available: bool,
    #[cfg(target_os = "macos")]
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ne_mach_service: Option<String>,
    ne_shutdown: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    routing_logs: Arc<RoutingLogStore>,
    traces: Arc<crate::traces::FlowLedger>,
    traffic: Arc<TrafficCounters>,
    // Serialize admission with down, but release before blocking platform setup.
    admission: Arc<Mutex<()>>,
    stop_attempt: tokio::sync::watch::Sender<()>,
    lifecycle: Arc<Mutex<()>>,
    hosted_domains: Arc<Mutex<()>>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    reconnect: Arc<Mutex<ReconnectControl>>,
    recovery: Arc<Mutex<RecoveryEngine>>,
    recovery_context: Arc<Mutex<Option<ActiveRecoveryContext>>>,
}

#[derive(Debug, Clone)]
struct ActiveRecoveryContext {
    attempt: u64,
    chain_id: String,
    profile: Option<String>,
    enabled: bool,
    opt_in: bool,
    mode: String,
}

struct PreparedUp {
    name: String,
    profile_path: Option<PathBuf>,
    outbound_tag: String,
    outbound: Option<OutboundConfig>,
    dns: PipelineConfig,
    runtime: Runtime,
    previous_state: String,
    post_quantum_warnings: std::collections::BTreeSet<&'static str>,
    switch_endpoints: Option<BTreeMap<(String, u16), std::net::SocketAddr>>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    reconnect_endpoints: Option<crate::driver_session::ReconnectEndpoints>,
    direct_only: bool,
}

struct PreparedBypassRuntime {
    profile: String,
    runtime: Arc<Runtime>,
    router: ordonnanz_route::Router,
    pipeline: Pipeline,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct NeSessionSpec {
    pub outbound: OutboundConfig,
    pub netstack: ordonnanz_client_core::netstack::NetstackConfig,
    pub server_ip: String,
}

/// Only successful DNS answers carry scheduling observations.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct NeDnsReply {
    pub(crate) response: Vec<u8>,
    pub(crate) observation: Option<(String, ordonnanz_dns::Resolution)>,
}

// Keep the owned session intact for guarded disconnect and restart recovery.
// Only the live response changes. Never forward raw helper errors to the UI.
#[cfg(any(target_os = "windows", test))]
fn windows_packet_status(mut status: StatusResponse, stopped: bool) -> StatusResponse {
    if stopped && status.state == "active" {
        status.state = "error".into();
        status.resolver = None;
        status.last_exit_reason = Some(
            "Windows tunnel packet processing stopped. Check the helper service and reconnect."
                .into(),
        );
    }
    status
}

impl ControlBackend {
    fn open(
        profiles_dir: PathBuf,
        state_dir: PathBuf,
        tunnel_template: Option<UpArgs>,
        manage_os_proxy: bool,
        ne_ipc_available: bool,
        ne_mach_service: Option<String>,
    ) -> Result<Self> {
        #[cfg(not(target_os = "macos"))]
        let _ = ne_mach_service;
        std::fs::create_dir_all(&state_dir)
            .with_context(|| format!("cannot create state directory {}", state_dir.display()))?;
        crate::fs_secure::restrict_dir(&state_dir);
        let state_path = state_dir.join(STATE_FILE_NAME);
        let recovery_latest = load_recovery_report(&state_dir);
        let metrics = Arc::new(new_metrics());
        let mut state = fresh_state();
        let mut recovered = false;
        let mut restored_routing_logs: Vec<RoutingLogEntry> = Vec::new();
        let mut restored_traffic = PersistedTraffic::default();
        if state_path.exists() {
            match load_persisted(&state_path) {
                Ok(persisted) => {
                    validate_tun_resources(&persisted.settings)
                        .map_err(|error| anyhow::anyhow!(error.message))?;
                    if let Err(error) = metrics.restore(&persisted.metrics) {
                        let backup = state_dir.join(CORRUPT_BACKUP_NAME);
                        let _ = std::fs::copy(&state_path, &backup);
                        push_log(
                            &mut state,
                            "warn",
                            format!(
                                "state recovery failed ({error}); previous file copied to {}",
                                backup.display()
                            ),
                        );
                        state.status.last_exit_reason =
                            Some("recovered from invalid persisted metrics".to_string());
                        push_event(&mut state, "recovery", "invalid persisted metrics");
                        recovered = true;
                    } else {
                        restored_routing_logs = persisted.routing_logs;
                        restored_traffic = persisted.traffic;
                        if restored_traffic.lifetime_bytes_up == 0
                            && restored_traffic.lifetime_bytes_down == 0
                        {
                            restored_traffic.lifetime_bytes_up = persisted.status.bytes_up;
                            restored_traffic.lifetime_bytes_down = persisted.status.bytes_down;
                        }
                        state = ControlState {
                            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                            pending_domains: Default::default(),
                            optimizer_direct_domains: persisted.optimizer_direct_domains,
                            optimizer_profile: persisted.optimizer_profile,
                            game_preferences: persisted.game_preferences,
                            custom_apps: persisted.custom_apps,
                            traffic_priority: persisted.traffic_priority,
                            optimizer_auto_categories: persisted.optimizer_auto_categories,
                            cleanup_pending: persisted.cleanup_pending,
                            profile_switch_guard: persisted.profile_switch_guard,
                            switch_endpoints: BTreeMap::new(),
                            attempt: 0,
                            startup_stage: "preparing",
                            startup_stage_started: Instant::now(),
                            status: persisted.status,
                            runtime: None,
                            dns: None,
                            dns_preferences: persisted.dns_preferences,
                            applied_config: persisted.applied_config,
                            bypass_route: persisted.bypass_route,
                            config_generation: persisted.config_generation,
                            profiles: persisted.profiles,
                            profile_groups: persisted.profile_groups,
                            local_profile_groups: persisted.local_profile_groups,
                            subscription_groups: persisted.subscription_groups,
                            subscriptions: persisted.subscriptions,
                            subscription_cancels: HashMap::new(),
                            event_log: persisted.event_log,
                            logs: persisted.logs,
                            events: persisted.events,
                            settings: persisted.settings,
                            outbound: None,
                            test_jobs: Vec::new(),
                            next_test_id: 1,
                            bypass_jobs: BTreeMap::new(),
                            next_bypass_job_id: 1,
                            tunnel: None,
                            local_proxy: None,
                            os_proxy: None,
                        };
                    }
                }
                Err(error) => {
                    let backup = state_dir.join(CORRUPT_BACKUP_NAME);
                    let _ = std::fs::copy(&state_path, &backup);
                    push_log(
                        &mut state,
                        "warn",
                        format!(
                            "corrupt daemon state ({error}); previous file copied to {}",
                            backup.display()
                        ),
                    );
                    state.status.last_exit_reason =
                        Some("recovered from corrupt daemon state".to_string());
                    push_event(&mut state, "recovery", "corrupt daemon state");
                    recovered = true;
                }
            }
        }

        let mut migrated_iran_route = false;
        if let Some(route) = state.bypass_route.as_mut() {
            migrated_iran_route |=
                crate::routing_bypass::ensure_iran_direct_suffix(&mut route.rules);
        }
        if let Some(applied) = state.applied_config.as_mut() {
            if let Some(route_value) = applied.get_mut("route") {
                if let Ok(mut route) = serde_json::from_value::<RouteConfig>(route_value.clone()) {
                    if crate::routing_bypass::ensure_iran_direct_suffix(&mut route.rules) {
                        if let Ok(updated) = serde_json::to_value(&route) {
                            *route_value = updated;
                            migrated_iran_route = true;
                        }
                    }
                }
            }
        }
        if migrated_iran_route {
            push_log(
                &mut state,
                "info",
                "upgraded direct Iranian bypass rule to include .ir domains".to_string(),
            );
            push_event(
                &mut state,
                "bypass",
                "migrated direct Iranian rule with .ir suffix".to_string(),
            );
        }
        let optimizer_domains = state.optimizer_direct_domains.clone();
        if let Some(applied) = state.applied_config.as_mut() {
            let _ = ensure_optimizer_direct_rules(applied, &optimizer_domains);
        }
        if let Some(route) = state.bypass_route.as_mut() {
            if let Ok(mut value) = serde_json::to_value(&*route) {
                if ensure_optimizer_direct_rules(&mut value, &optimizer_domains).unwrap_or(0) > 0 {
                    if let Ok(updated) = serde_json::from_value::<RouteConfig>(value) {
                        *route = updated;
                    }
                }
            }
        }

        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        state
            .pending_domains
            .sync_persistent(&state.optimizer_direct_domains, None);

        let timestamp = rfc3339(now_seconds());
        if let Err(error) = sync_profile_store(&mut state.profiles, &profiles_dir, &timestamp) {
            push_log(
                &mut state,
                "warn",
                format!(
                    "profile directory sync failed: {}",
                    redact(&error.to_string())
                ),
            );
        }
        if state.profile_groups.is_empty() {
            state.profile_groups.push("local".to_string());
        }
        if state.subscription_groups.is_empty() {
            if let Err(error) = load_subscription_seed(&state_dir, &mut state.subscription_groups) {
                push_log(
                    &mut state,
                    "warn",
                    format!("subscription seed failed: {}", redact(&error.to_string())),
                );
            }
        }

        if recovered {
            let revision = state
                .profiles
                .current_pointer()
                .map_or(0, |pointer| pointer.revision);
            record_state_event(
                &mut state,
                revision,
                "startup",
                "idle",
                "recovered from corrupt state".to_string(),
            );
            let _ = metrics.increment(METRIC_STATE_TRANSITIONS, &[]);
        }

        let interrupted_macos_tun = cfg!(target_os = "macos")
            && tunnel_template.is_some()
            && state.status.state == "active"
            && matches!(
                state.settings.connection.mode.as_str(),
                "tun" | "tun+system-proxy" | "tun+local-proxy" | "optimizer"
            );
        if matches!(state.status.state.as_str(), "starting" | "stopping")
            || state.cleanup_pending
            || interrupted_macos_tun
        {
            let cleanup = cleanup_interrupted_session(
                &state.settings,
                tunnel_template.as_ref(),
                manage_os_proxy,
                &state_dir,
            );
            state.cleanup_pending = cleanup.is_err();
            let (phase, reason) = if cleanup.is_ok() {
                (
                    "idle",
                    "Connection interrupted by core restart. Check network settings before reconnecting.",
                )
            } else if cfg!(target_os = "macos") && state.status.state == "stopping" {
                ("stopping", TUNNEL_CLEANUP_PENDING)
            } else if cfg!(target_os = "macos") {
                ("error", TUNNEL_CLEANUP_PENDING)
            } else {
                ("error", CLEANUP_PENDING)
            };
            state.profiles.deactivate();
            state.status = StatusResponse {
                state: phase.into(),
                last_profile: state.status.last_profile.take(),
                last_exit_reason: Some(reason.into()),
                ..StatusResponse::default()
            };
            push_event(&mut state, "recovery", reason);
        }

        // Rebuild the active runtime if the previous process left an active profile.
        if state.status.state == "active" {
            let profile_name = state.status.profile.clone();
            let generation = state.status.generation.max(1);
            let recovered_runtime = match profile_name.as_deref() {
                Some(name) => {
                    let recovery_path = profile_files(&profiles_dir)
                        .ok()
                        .and_then(|files| {
                            files
                                .into_iter()
                                .find(|(candidate, _)| candidate == name)
                                .map(|(_, path)| path)
                        })
                        .or_else(|| subscription_profile_path_for_state(&state, &state_dir, name));
                    match recovery_path {
                        Some(path) => recover_runtime(
                            &path,
                            name,
                            generation,
                            &mut state.profiles,
                            state.bypass_route.as_ref(),
                            &state_dir.join("rule-sets"),
                            (
                                &state.dns_preferences,
                                state.settings.requires_hybrid_key_exchange(),
                                state.settings.connection.private_direct.unwrap_or(true),
                            ),
                        ),
                        None => Err(anyhow::anyhow!("profile `{name}` file is missing")),
                    }
                }
                None => Err(anyhow::anyhow!("active state has no profile name")),
            };
            match recovered_runtime {
                Ok((runtime, dns, outbound)) => {
                    let generation = runtime.generation();
                    state.status.generation = generation;
                    state.runtime = Some(Arc::new(runtime));
                    state.dns = Some(dns);
                    state.outbound = Some(outbound);
                    let revision = state
                        .profiles
                        .current_pointer()
                        .map_or(0, |pointer| pointer.revision);
                    push_log(
                        &mut state,
                        "info",
                        format!(
                            "recovered active profile `{}` at generation {}",
                            profile_name.as_deref().unwrap_or("unknown"),
                            generation
                        ),
                    );
                    record_state_event(
                        &mut state,
                        revision,
                        "restart",
                        "active",
                        format!(
                            "recovered profile {}",
                            profile_name.as_deref().unwrap_or("unknown")
                        ),
                    );
                }
                Err(error) => {
                    let reason = format!(
                        "recovery failed for profile `{}`: {}",
                        profile_name.as_deref().unwrap_or("unknown"),
                        redact(&format!("{error:#}"))
                    );
                    state.runtime = None;
                    state.dns = None;
                    state.outbound = None;
                    state.status.state = "error".to_string();
                    state.status.generation = 0;
                    state.status.since = Some(now_seconds());
                    state.status.last_exit_reason = Some(reason.clone());
                    push_log(&mut state, "error", reason.clone());
                    push_event(&mut state, "recovery_failed", reason.clone());
                    record_state_event(&mut state, 0, "restart", "error", reason);
                }
            }
        }

        if (tunnel_template.is_some() || ne_ipc_available) && state.status.state == "active" {
            state.runtime = None;
            state.dns = None;
            state.outbound = None;
            state.status.state = "error".to_string();
            state.status.generation = 0;
            state.status.last_exit_reason =
                Some("active tunnel requires a new session after daemon restart".to_string());
            push_log(
                &mut state,
                "warn",
                "tunnel sessions are not recovered automatically after restart",
            );
        }
        #[cfg(target_os = "macos")]
        if manage_os_proxy
            && state.status.state == "active"
            && state.settings.connection.mode == "system-proxy"
        {
            let port = state.settings.connection.proxy_port;
            let cleanup = ordonnanz_platform::macos::MacosSystemProxy::new()
                .clear_matching("127.0.0.1", port);
            let reason = "system-proxy session was interrupted by a daemon restart; stale proxy settings were cleared and the profile must reconnect".to_string();
            state.runtime = None;
            state.dns = None;
            state.outbound = None;
            state.status.state = "error".to_string();
            state.status.generation = 0;
            state.status.resolver = None;
            state.status.since = Some(now_seconds());
            state.status.last_exit_reason = Some(reason.clone());
            push_log(&mut state, "warn", reason);
            push_event(
                &mut state,
                "recovery",
                "interrupted system-proxy session".to_string(),
            );
            if let Err(error) = cleanup {
                push_log(
                    &mut state,
                    "warn",
                    format!(
                        "stale system proxy cleanup failed: {}",
                        redact(&error.to_string())
                    ),
                );
            }
        }
        #[cfg(target_os = "windows")]
        if manage_os_proxy && mode_uses_os_proxy(&state.settings.connection.mode) {
            let was_active = state.status.state == "active";
            let port = state.settings.connection.proxy_port;
            let cleanup =
                ordonnanz_platform::windows_system_proxy::clear_matching_current("127.0.0.1", port);
            if let Err(error) = cleanup {
                push_log(
                    &mut state,
                    "warn",
                    format!(
                        "stale Windows system proxy cleanup failed: {}",
                        redact(&error.to_string())
                    ),
                );
            }
            if was_active {
                let reason = "system-proxy session was interrupted by a daemon restart; stale proxy settings were cleared and the profile must reconnect".to_string();
                state.runtime = None;
                state.dns = None;
                state.outbound = None;
                state.status.state = "error".to_string();
                state.status.generation = 0;
                state.status.resolver = None;
                state.status.since = Some(now_seconds());
                state.status.last_exit_reason = Some(reason.clone());
                push_log(&mut state, "warn", reason);
                push_event(
                    &mut state,
                    "recovery",
                    "interrupted system-proxy session".to_string(),
                );
            }
        }

        let routing_logs = Arc::new(RoutingLogStore::from_entries(
            MAX_ROUTING_LOG_ENTRIES,
            restored_routing_logs,
        ));
        let traffic = Arc::new(TrafficCounters::from_persisted(restored_traffic));
        let traces = Arc::new(crate::traces::FlowLedger::new(
            Some(Arc::clone(&routing_logs)),
            Some(traffic.decision_sink()),
        ));
        traces.set_optimizer_profile(state.optimizer_profile);
        let _ = traces.load_geo(state_dir.clone(), None, false);
        traces.set_game_preferences(&state.game_preferences);
        traces.set_custom_apps(&state.custom_apps);
        traces.set_traffic_priority(state.traffic_priority);
        traces.set_optimizer_auto_categories(&state.optimizer_auto_categories);
        traces.install_attribution(Arc::new(ordonnanz_platform::attribution::default_resolver()));
        let backend = Self {
            profiles_dir,
            state_dir,
            state_path,
            state: Arc::new(Mutex::new(state)),
            metrics,
            test_condvar: Arc::new(Condvar::new()),
            tunnel_template,
            manage_os_proxy,
            ne_ipc_available,
            #[cfg(target_os = "macos")]
            ne_mach_service,
            ne_shutdown: Arc::new(Mutex::new(None)),
            traces,
            routing_logs,
            traffic,
            admission: Arc::new(Mutex::new(())),
            stop_attempt: tokio::sync::watch::channel(()).0,
            lifecycle: Arc::new(Mutex::new(())),
            hosted_domains: Arc::new(Mutex::new(())),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            reconnect: Arc::new(Mutex::new(ReconnectControl::default())),
            recovery: Arc::new(Mutex::new(RecoveryEngine::with_latest(recovery_latest))),
            recovery_context: Arc::new(Mutex::new(None)),
        };
        {
            let mut guard = backend.lock();
            if guard.profile_switch_guard {
                if let Err(error) = backend.set_idle_profile_switch_guard(true) {
                    guard.status.state = "error".into();
                    guard.status.last_exit_reason = Some(error.message.clone());
                    push_log(&mut guard, "error", error.message);
                }
            } else if cfg!(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            )) && guard.settings.connection.kill_switch
            {
                if let Err(error) = backend.set_network_guard(true) {
                    guard.status.state = "error".into();
                    guard.status.last_exit_reason = Some(error.message.clone());
                    push_log(&mut guard, "error", error.message);
                }
            }
            backend.persist(&guard)?;
        }
        Ok(backend)
    }

    fn lock(&self) -> MutexGuard<'_, ControlState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_recovery(&self) -> MutexGuard<'_, RecoveryEngine> {
        match self.recovery.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn lock_reconnect(&self) -> MutexGuard<'_, ReconnectControl> {
        match self.reconnect.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn clear_reconnect_intent(&self) {
        *self.lock_reconnect() = ReconnectControl::default();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn begin_auto_reconnect(&self, profile: &str, reason: &str, attempt: u64) {
        let _lifecycle = self.lifecycle_lock();
        let (os_proxy, tunnel, proxy, interrupted_attempt, pending) = {
            let mut state = self.lock();
            if state.attempt != attempt
                || state.status.state != "active"
                || state.status.profile.as_deref() != Some(profile)
            {
                return;
            }
            let from = state.status.state.clone();
            let revision = state
                .profiles
                .current_pointer()
                .map_or(0, |pointer| pointer.revision);
            let os_proxy = state.os_proxy.take();
            let tunnel = state.tunnel.take();
            let proxy = state.local_proxy.take();
            state.status.state = "error".to_string();
            state.status.profile = Some(profile.to_string());
            state.status.since = Some(now_seconds());
            state.status.resolver = None;
            state.status.generation = 0;
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            let endpoints = state
                .runtime
                .as_ref()
                .filter(|_| state.settings.connection.kill_switch)
                .map(|runtime| {
                    let snapshot = runtime.snapshot();
                    snapshot
                        .outbounds()
                        .filter_map(|(tag, config)| {
                            let pinned = snapshot.outbound(tag)?;
                            let address = std::net::SocketAddr::new(
                                pinned.server().parse().ok()?,
                                pinned.port(),
                            );
                            Some(((config.server().to_owned(), config.port()), address))
                        })
                        .collect()
                });
            let pending = PendingReconnect {
                profile: profile.to_owned(),
                reason: reason.to_owned(),
                attempts: 0,
                next_attempt: Instant::now(),
                waiting_offline: false,
                network_failures: 0,
                recovery_chain: format!("reconnect-{profile}-{}-{attempt}", now_seconds()),
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                endpoints,
            };
            let reconnect = state.settings.connection.reconnect_on_network_change;
            let detail = if reconnect {
                format!("{reason}; reconnecting automatically")
            } else {
                format!("{reason}; automatic network reconnect is off")
            };
            state.status.last_exit_reason = Some(detail.clone());
            state.runtime = None;
            state.dns = None;
            state.outbound = None;
            state.profiles.deactivate();
            self.traffic.deactivate_profile();
            push_log(
                &mut state,
                "warn",
                format!("connection interrupted: {detail}"),
            );
            self.routing_logs.record(
                "warn",
                "router",
                format!("router: connection interrupted ({detail})"),
            );
            push_event(
                &mut state,
                if reconnect {
                    "reconnect"
                } else {
                    "network_change"
                },
                format!("profile={profile} reason={reason}"),
            );
            record_state_event(&mut state, revision, &from, "error", detail);
            let _ = self.metrics.increment(METRIC_STATE_TRANSITIONS, &[]);
            let _ = self.persist(&state);
            (os_proxy, tunnel, proxy, state.attempt, pending)
        };
        if let Some(tunnel) = tunnel {
            self.stop_platform_tunnel_in_background(tunnel);
        }
        if let Some(os_proxy) = os_proxy {
            os_proxy.disable();
        }
        if let Some(proxy) = proxy {
            proxy.stop();
        }
        let state = self.lock();
        if state.attempt != interrupted_attempt
            || state.status.state != "error"
            || !state.settings.connection.reconnect_on_network_change
        {
            return;
        }
        *self.lock_reconnect() = ReconnectControl {
            pending: Some(pending),
            ..ReconnectControl::default()
        };
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn reconnect_failed(&self, pending: &PendingReconnect, attempt: u64, error: &DaemonError) {
        if error.code == "ECANCELLED" {
            return;
        }
        let mut state = self.lock();
        let mut control = self.lock_reconnect();
        let Some(current) = control.pending.as_mut().filter(|current| {
            current.profile == pending.profile && current.attempts == pending.attempts
        }) else {
            return;
        };
        if state.attempt != attempt
            || !matches!(state.status.state.as_str(), "error" | "starting")
            || state.status.profile.as_deref() != Some(pending.profile.as_str())
        {
            return;
        }
        if error.code == "ENETWAIT" {
            current.network_failures = current.network_failures.saturating_add(1);
            let delay = reconnect_backoff(current.network_failures);
            current.next_attempt = Instant::now() + delay;
            advance_startup_stage(&mut state, "waiting_for_network");
            state.status.state = "error".to_string();
            state.status.last_exit_reason = Some(format!(
                "{}; checking again in {}s",
                error.message,
                delay.as_secs()
            ));
            if current.network_failures == 1 {
                push_log(&mut state, "info", error.message.clone());
                push_event(&mut state, "reconnect_waiting", error.message.clone());
            }
            let _ = self.persist(&state);
            return;
        }
        let attempts = pending.attempts.saturating_add(1);
        let delay = reconnect_backoff(attempts);
        let exhausted = attempts >= MAX_AUTO_RECONNECT_ATTEMPTS;
        let detail = connection_failure_detail(error);
        advance_startup_stage(&mut state, "failed");
        state.status.state = "error".to_string();
        state.status.profile = Some(pending.profile.clone());
        state.status.since = Some(now_seconds());
        state.status.resolver = None;
        state.status.generation = 0;
        state.status.last_exit_reason = Some(if exhausted {
            format!("{detail} (auto reconnect stopped after {attempts} attempts)")
        } else {
            format!(
                "{detail}; retrying in {}s (attempt {attempts}/{MAX_AUTO_RECONNECT_ATTEMPTS})",
                delay.as_secs()
            )
        });
        push_log(
            &mut state,
            "warn",
            format!("reconnect attempt {attempts} failed: {detail}"),
        );
        push_event(
            &mut state,
            "reconnect_failed",
            format!(
                "profile={} attempt={attempts} reason={detail}",
                pending.profile
            ),
        );
        let _ = self.persist(&state);
        if exhausted {
            control.pending = None;
        } else {
            current.attempts = attempts;
            current.next_attempt = Instant::now() + delay;
            current.waiting_offline = false;
            current.network_failures = 0;
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn health_tick(&self) {
        #[cfg(target_os = "macos")]
        if self.retry_macos_tunnel_cleanup() {
            return;
        }
        let active = {
            let state = self.lock();
            if state.status.state == "active" {
                state.status.profile.clone().and_then(|profile| {
                    state.tunnel.as_ref().map(|tunnel| {
                        let outbound = state.outbound.clone();
                        (
                            profile,
                            tunnel.fault(),
                            tunnel.permit_server(),
                            outbound,
                            state.attempt,
                        )
                    })
                })
            } else {
                None
            }
        };
        if let Some((profile, fault, server, outbound, attempt)) = active {
            if let Some(reason) = fault {
                self.begin_auto_reconnect(&profile, &reason, attempt);
                return;
            }
            let now = Instant::now();
            let probe_due = {
                let mut control = self.lock_reconnect();
                if control.pending.is_some() {
                    false
                } else if control.next_probe.is_none_or(|at| now >= at) {
                    control.next_probe = Some(now + Duration::from_secs(8));
                    true
                } else {
                    false
                }
            };
            if probe_due {
                let timeout = Duration::from_millis(1500);
                let reachable = server.is_some_and(|server| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .is_ok_and(|runtime| {
                            runtime
                                .block_on(crate::driver_session::check_transport_endpoint(
                                    server,
                                    outbound.as_ref(),
                                    timeout,
                                ))
                                .is_ok()
                        })
                });
                if self.lock().attempt != attempt {
                    return;
                }
                if reachable {
                    let previous = {
                        let mut control = self.lock_reconnect();
                        let previous = control.probe_failures;
                        control.probe_failures = 0;
                        previous
                    };
                    if previous > 0 {
                        let mut state = self.lock();
                        push_log(&mut state, "info", "VPN server reachability restored");
                        let _ = self.persist(&state);
                    }
                } else {
                    let failures = {
                        let mut control = self.lock_reconnect();
                        control.probe_failures = control.probe_failures.saturating_add(1);
                        control.probe_failures
                    };
                    if failures >= 2 {
                        self.begin_auto_reconnect(
                            &profile,
                            "VPN server unreachable after a network change",
                            attempt,
                        );
                        return;
                    }
                    let mut state = self.lock();
                    push_log(
                        &mut state,
                        "warn",
                        format!(
                            "VPN server reachability probe failed ({failures}/2); checking again before reconnecting"
                        ),
                    );
                    let _ = self.persist(&state);
                }
            }
            return;
        }
        let (pending, waiting_attempt) = {
            let mut state = self.lock();
            let mut control = self.lock_reconnect();
            if !state.settings.connection.reconnect_on_network_change {
                if control.pending.take().is_some() && state.status.state == "error" {
                    state.status.last_exit_reason =
                        Some("Automatic network reconnect is off".to_owned());
                    let _ = self.persist(&state);
                }
                return;
            }
            let Some(pending) = control.pending.clone() else {
                return;
            };
            if state.status.state != "error"
                || state.status.profile.as_deref() != Some(pending.profile.as_str())
            {
                return;
            }
            (pending, state.attempt)
        };
        let now = Instant::now();
        if now < pending.next_attempt {
            return;
        }
        let network_available = reconnect_route_available();
        if !network_available {
            let first_wait = {
                let mut control = self.lock_reconnect();
                match control.pending.as_mut() {
                    Some(current)
                        if current.profile == pending.profile
                            && current.attempts == pending.attempts =>
                    {
                        current.next_attempt = now + Duration::from_secs(2);
                        let first = !current.waiting_offline;
                        current.waiting_offline = true;
                        first
                    }
                    _ => false,
                }
            };
            if first_wait {
                let mut state = self.lock();
                if state.attempt == waiting_attempt && state.status.state == "error" {
                    state.status.last_exit_reason = Some(format!(
                        "network offline (no default route); waiting to reconnect — {}",
                        pending.reason
                    ));
                    push_log(
                        &mut state,
                        "warn",
                        format!(
                            "network offline; waiting for a route to reconnect profile `{}`",
                            pending.profile
                        ),
                    );
                    push_event(
                        &mut state,
                        "network_offline",
                        format!("profile={} waiting for a default route", pending.profile),
                    );
                    let _ = self.persist(&state);
                }
            }
            return;
        }
        if pending.waiting_offline {
            let still_same = {
                let mut control = self.lock_reconnect();
                match control.pending.as_mut() {
                    Some(current)
                        if current.profile == pending.profile
                            && current.attempts == pending.attempts =>
                    {
                        current.waiting_offline = false;
                        current.network_failures = 0;
                        true
                    }
                    _ => false,
                }
            };
            if !still_same {
                return;
            }
            let mut state = self.lock();
            if state.attempt != waiting_attempt || state.status.state != "error" {
                return;
            }
            push_log(
                &mut state,
                "info",
                format!(
                    "network route restored; reconnecting profile `{}`",
                    pending.profile
                ),
            );
            push_event(
                &mut state,
                "network_restored",
                format!("profile={} default route restored", pending.profile),
            );
            let _ = self.persist(&state);
        }
        let prepared = match self.prepare_up(&UpRequest {
            profile: Some(pending.profile.clone()),
            wait: Some(true),
            ..UpRequest::default()
        }) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.reconnect_failed(&pending, waiting_attempt, &error);
                return;
            }
        };
        let Ok(admission) = self.admission.try_lock() else {
            return;
        };
        let still_pending = {
            let state = self.lock();
            let control = self.lock_reconnect();
            state.settings.connection.reconnect_on_network_change
                && (state.attempt == waiting_attempt
                    && state.status.state == "error"
                    && state.status.profile.as_deref() == Some(pending.profile.as_str()))
                && control.pending.as_ref().is_some_and(|current| {
                    current.profile == pending.profile && current.attempts == pending.attempts
                })
        };
        if !still_pending {
            return;
        }
        let attempt = match self.mark_starting(&pending.profile, false) {
            Ok((_, attempt)) => attempt,
            Err(error) => {
                self.reconnect_failed(&pending, waiting_attempt, &error);
                return;
            }
        };
        drop(admission);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut prepared = PreparedUp {
            reconnect_endpoints: pending.endpoints.clone(),
            ..prepared
        };
        if let Err(error) = self.prepare_protected_switch(&mut prepared) {
            self.reconnect_failed(&pending, attempt, &error);
            return;
        }
        match self.activate_prepared(prepared, attempt, true) {
            Ok(_) => {
                let mut state = self.lock();
                let mut control = self.lock_reconnect();
                if state.attempt != attempt
                    || state.status.state != "active"
                    || !control.pending.as_ref().is_some_and(|current| {
                        current.profile == pending.profile && current.attempts == pending.attempts
                    })
                {
                    return;
                }
                *control = ReconnectControl::default();
                push_log(
                    &mut state,
                    "info",
                    format!(
                        "reconnected after {} (attempt {})",
                        pending.reason,
                        pending.attempts + 1
                    ),
                );
                push_event(
                    &mut state,
                    "reconnected",
                    format!(
                        "profile={} attempts={}",
                        pending.profile,
                        pending.attempts + 1
                    ),
                );
                let _ = self.persist(&state);
                drop(control);
                drop(state);
                let was_retrying = {
                    let mut engine = self.lock_recovery();
                    let was = engine
                        .latest_report()
                        .is_some_and(|report| report.outcome == RecoveryOutcome::Retrying);
                    engine.mark_recovered(now_seconds());
                    was
                };
                if was_retrying {
                    let mut state = self.lock();
                    push_event(
                        &mut state,
                        "recovery_succeeded",
                        "connection active after automatic recovery".to_string(),
                    );
                    push_log(
                        &mut state,
                        "info",
                        "auto recovery: connection active after automatic recovery".to_string(),
                    );
                    let _ = self.persist(&state);
                }
            }
            Err(error) => {
                let auto_recovery = self.lock().settings.connection.auto_recovery;
                if auto_recovery && self.recover_reconnect_failure(&pending, attempt, &error) {
                    let mut control = self.lock_reconnect();
                    if let Some(current) = control.pending.as_mut().filter(|current| {
                        current.profile == pending.profile && current.attempts == pending.attempts
                    }) {
                        current.next_attempt = Instant::now();
                    }
                    return;
                }
                self.reconnect_failed(&pending, attempt, &error);
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn recover_reconnect_failure(
        &self,
        pending: &PendingReconnect,
        attempt: u64,
        error: &DaemonError,
    ) -> bool {
        if matches!(
            error.code.as_str(),
            "ECANCELLED" | "EINVAL" | "ECONFIG" | "ENOENT" | "EBUSY" | "ENETWAIT"
        ) {
            return false;
        }
        let platform = current_platform();
        let mode_string = self.lock().settings.connection.mode.clone();
        let mode = RecoveryMode::parse(&mode_string).unwrap_or(RecoveryMode::Tun);
        let socket = self
            .tunnel_template
            .as_ref()
            .map(|args| args.helper_socket.clone());
        let mut runner = HelperSocketRunner::new(socket);
        let now = now_seconds();
        let snapshot = probe_snapshot(platform, mode, &mut runner);
        let failure = FailureContext {
            platform,
            mode,
            trigger: RecoveryTrigger::FailedConnect,
            code: error.code.clone(),
            message: error.message.clone(),
            stage: None,
        };
        let result = {
            let mut engine = self.lock_recovery();
            engine.recover_failed_attempt(
                &failure,
                &snapshot,
                &mut runner,
                &pending.recovery_chain,
                attempt,
                Some(&pending.profile),
                now,
            )
        };
        let _ = write_recovery_report(&self.state_dir, &result.report);
        self.record_recovery_report(&result.report);
        result.retry
    }

    fn live_status(&self, state: &ControlState) -> StatusResponse {
        #[allow(unused_mut)]
        let mut status = self.status_snapshot(state);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            status.reconnect_pending = (matches!(status.state.as_str(), "error" | "starting")
                && state.settings.connection.reconnect_on_network_change
                && self.lock_reconnect().pending.is_some())
            .then_some(true);
        }

        #[cfg(target_os = "windows")]
        let status = windows_packet_status(
            status,
            state
                .tunnel
                .as_ref()
                .is_some_and(PlatformTunnel::packet_loop_stopped),
        );
        status
    }

    fn status_snapshot(&self, state: &ControlState) -> StatusResponse {
        let mut status = state.status.clone();
        let routes = self.traffic.session_bytes_by_decision();
        let (lifetime_up, lifetime_down) = self.traffic.snapshot();
        (status.bytes_up, status.bytes_down) =
            [routes.direct, routes.proxy, routes.blocked, routes.unknown]
                .iter()
                .fold((0_u64, 0_u64), |(up, down), bucket| {
                    (
                        up.saturating_add(bucket.up),
                        down.saturating_add(bucket.down),
                    )
                });
        status.session_bytes_by_decision = Some(routes);
        status.lifetime_bytes_up = lifetime_up;
        status.lifetime_bytes_down = lifetime_down;
        status.startup_stage =
            (status.state == "starting").then(|| state.startup_stage.to_string());
        status.profile_switch_guard = state.profile_switch_guard.then_some(true);
        status.startup_dns_warning = None;
        #[cfg(target_os = "macos")]
        if status.state == "active" {
            status.startup_dns_warning = state
                .tunnel
                .as_ref()
                .and_then(PlatformTunnel::startup_dns_warning);
        }
        let (version, binary_bytes) = running_core_identity();
        status.version.clone_from(version);
        status.binary_bytes = *binary_bytes;
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Some((version, binary_bytes)) = state
            .tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.update.as_ref())
            .and_then(|update| update.promoted_identity())
        {
            status.version = version;
            if binary_bytes > 0 {
                status.binary_bytes = binary_bytes;
            }
        }
        status.active_connections = self.traces.active_count();
        status.tls_negotiations.clear();
        status.post_quantum = None;
        if let Some(runtime) = state.runtime.as_ref().filter(|_| status.state == "active") {
            let snapshot = runtime.snapshot();
            status.post_quantum =
                crate::post_quantum::summarize(snapshot.outbounds().map(|(_, config)| config));
            status.tls_negotiations = snapshot
                .outbounds()
                .filter_map(|(outbound, config)| {
                    let observed = config.tls()?.latest_negotiation()?;
                    let key_exchange = match observed.key_exchange {
                        TlsKeyExchange::X25519 | TlsKeyExchange::OtherClassical => {
                            TlsKeyExchangeStatus::Classical
                        }
                        TlsKeyExchange::X25519MlKem768 => TlsKeyExchangeStatus::Hybrid,
                    };
                    Some(OutboundTlsStatus {
                        outbound: outbound.to_string(),
                        key_exchange,
                        reality_pqv_verified: observed.reality_pqv_verified,
                    })
                })
                .collect();
        }
        if status.state == "active" && status.post_quantum.is_none() {
            status.post_quantum = crate::post_quantum::summarize(state.outbound.iter());
        }
        status.recovery = self
            .lock_recovery()
            .latest_report()
            .map(|report| RecoveryStateView {
                report_id: report.id.clone(),
                outcome: report.outcome,
                attempts: report.attempts,
                pending_confirmations: report.pending_confirmations.len(),
                summary: report.summary.clone(),
            });
        status
    }

    fn report_startup(&self, attempt: u64, stage: &'static str) {
        let mut state = self.lock();
        if state.attempt == attempt {
            advance_startup_stage(&mut state, stage);
        }
    }

    fn report_startup_log(&self, attempt: u64, level: &'static str, message: String) {
        let mut state = self.lock();
        if state.attempt == attempt {
            push_log(&mut state, level, redact(&message));
        }
    }

    fn lifecycle_lock(&self) -> MutexGuard<'_, ()> {
        match self.lifecycle.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn set_network_guard(&self, enabled: bool) -> Result<(), DaemonError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let args = self.tunnel_template.as_ref().ok_or_else(|| {
                DaemonError::config("The TUN helper is required to change the kill switch")
            })?;
            #[cfg(target_os = "linux")]
            let result = if enabled {
                crate::driver::hold_kill_switch(args)
            } else {
                crate::driver::release_kill_switch(args)
            };
            #[cfg(target_os = "macos")]
            let result = crate::driver_macos::set_kill_switch(args, enabled);
            #[cfg(target_os = "windows")]
            let result = crate::driver_windows::set_kill_switch(args, enabled);
            result.map_err(|error| {
                DaemonError::new(
                    "EKILLSWITCH",
                    format!(
                        "Could not {} the kill switch: {}",
                        if enabled { "enable" } else { "release" },
                        redact(&format!("{error:#}"))
                    ),
                    Some("Check that the TUN helper is running and try again"),
                    3,
                )
            })?;
        }
        let _ = enabled;
        Ok(())
    }

    fn set_idle_profile_switch_guard(&self, enabled: bool) -> Result<(), DaemonError> {
        let args = self.tunnel_template.as_ref().ok_or_else(|| {
            DaemonError::config("The TUN helper is required to change profile switch protection")
        })?;
        #[cfg(target_os = "linux")]
        let result = crate::driver::set_idle_profile_switch_guard(args, enabled);
        #[cfg(target_os = "macos")]
        let result = crate::driver_macos::set_idle_profile_switch_guard(args, enabled);
        #[cfg(target_os = "windows")]
        let result = crate::driver_windows::set_idle_profile_switch_guard(args, enabled);
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let result = {
            let _ = (args, enabled);
            Err(anyhow::anyhow!("Profile switch protection is unavailable"))
        };
        result.map_err(|error| Self::profile_switch_guard_error(&error))
    }

    fn profile_switch_guard_error(error: &anyhow::Error) -> DaemonError {
        DaemonError::new(
            "ESWITCHGUARD",
            format!(
                "Could not change profile switch protection: {}",
                redact(&format!("{error:#}"))
            ),
            Some("Check the network helper and select Disconnect to release a held block."),
            3,
        )
    }

    fn prepare_protected_switch(&self, prepared: &mut PreparedUp) -> Result<(), DaemonError> {
        let (has_tunnel, guarded, saved) = {
            let state = self.lock();
            (
                state.tunnel.is_some(),
                state.profile_switch_guard,
                state.switch_endpoints.clone(),
            )
        };
        if !has_tunnel && !guarded {
            return Ok(());
        }
        let snapshot = prepared.runtime.snapshot();
        let mut endpoints = BTreeMap::new();
        for (_, config) in snapshot.outbounds() {
            let key = (config.server().to_owned(), config.port());
            if endpoints.contains_key(&key) {
                continue;
            }
            let address = if let Some(address) = guarded.then(|| saved.get(&key)).flatten() {
                *address
            } else if has_tunnel {
                // Resolve with the previous tunnel intact. The helper does not open a
                // physical DNS exception for a profile replacement.
                resolve_outbound_server(config).map_err(|error| {
                    DaemonError::config(format!(
                        "Cannot resolve the next VPN server while connected: {}",
                        redact(&format!("{error:#}"))
                    ))
                })?
            } else if let Some(address) = saved.get(&key) {
                *address
            } else if let Ok(ip) = config
                .server()
                .trim()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
            {
                std::net::SocketAddr::new(ip, config.port())
            } else {
                return Err(DaemonError::invalid(
                    "The profile switch is still blocking the internet. Retry the same profile or select Disconnect to restore direct access.",
                ));
            };
            endpoints.insert(key, address);
        }
        prepared.switch_endpoints = Some(endpoints);
        Ok(())
    }

    fn validate_network_guard_change(
        &self,
        state: &ControlState,
        next: &SettingsDocument,
    ) -> Result<(), DaemonError> {
        if state.profile_switch_guard
            && (state.settings.connection.mode != next.connection.mode
                || state.settings.connection.kill_switch != next.connection.kill_switch)
        {
            return Err(DaemonError::invalid(
                "Disconnect to finish the protected profile switch before changing connection protection.",
            ));
        }
        if next.connection.kill_switch
            && (!cfg!(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            )) || self.tunnel_template.is_none()
                || !mode_uses_tun(&next.connection.mode)
                || next.connection.mode == "native"
                || mode_is_optimizer(&next.connection.mode))
        {
            return Err(DaemonError::config(
                "The kill switch requires a VPN TUN mode and cannot be combined with Optimizer only",
            ));
        }
        if state.settings.connection.kill_switch != next.connection.kill_switch {
            if state.tunnel.is_some() || !matches!(state.status.state.as_str(), "idle" | "error") {
                return Err(DaemonError::invalid(
                    "Disconnect before changing the kill switch",
                ));
            }
            self.set_network_guard(next.connection.kill_switch)?;
        }
        Ok(())
    }

    fn persist_settings_update(
        &self,
        state: &mut ControlState,
        previous: &SettingsDocument,
    ) -> Result<(), DaemonError> {
        if let Err(error) = self.persist(state) {
            if state.settings.connection.kill_switch != previous.connection.kill_switch {
                self.set_network_guard(previous.connection.kill_switch)?;
                state.settings = previous.clone();
            }
            return Err(error);
        }
        Ok(())
    }

    fn stop_connection(&self, request: DownRequest) -> Result<StatusResponse, DaemonError> {
        self.stop_connection_inner(request, false)
    }

    fn stop_connection_inner(
        &self,
        request: DownRequest,
        retry_pending: bool,
    ) -> Result<StatusResponse, DaemonError> {
        let reconcile = request.reconcile == Some(true);
        let _admission = self
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if retry_pending {
            let state = self.lock();
            if !state.cleanup_pending || state.status.state != "stopping" {
                return Ok(self.status_snapshot(&state));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        self.clear_reconnect_intent();
        {
            let mut state = self.lock();
            state.attempt = state.attempt.wrapping_add(1);
            self.traces.clear_game_pause();
            if reconcile && !retry_pending {
                push_event(
                    &mut state,
                    "recovery_emergency_started",
                    "Emergency recovery requested: stopping the session and reconciling helper state."
                        .to_string(),
                );
                push_log(
                    &mut state,
                    "info",
                    "emergency recovery: stopping the session and reconciling helper state"
                        .to_string(),
                );
            }
            if state.status.state == "starting" {
                advance_startup_stage(&mut state, "cancelled");
                state.status.state = "stopping".into();
            }
        }
        self.stop_attempt.send_replace(());
        self.signal_ne_shutdown();
        let _lifecycle = self.lifecycle_lock();
        let pending_settings = {
            let state = self.lock();
            state.cleanup_pending.then(|| state.settings.clone())
        };
        if let Some(settings) = pending_settings {
            cleanup_interrupted_session(
                &settings,
                self.tunnel_template.as_ref(),
                self.manage_os_proxy,
                &self.state_dir,
            )?;
            self.lock().cleanup_pending = false;
        }
        let (from, revision, os_proxy, tunnel, proxy) = {
            let mut state = self.lock();
            let from = state.status.state.clone();
            let revision = state
                .profiles
                .current_pointer()
                .map_or(0, |pointer| pointer.revision);
            state.status.state = "stopping".to_string();
            let _ = self.persist(&state);
            (
                from,
                revision,
                state.os_proxy.take(),
                state.tunnel.take(),
                state.local_proxy.take(),
            )
        };
        let cleanup = tunnel
            .map(|tunnel| self.stop_platform_tunnel(tunnel))
            .transpose();
        if let Some(os_proxy) = os_proxy {
            os_proxy.disable();
        }
        if let Some(proxy) = proxy {
            proxy.stop();
        }
        if let Err(error) = cleanup {
            self.traffic.deactivate_profile();
            return Err(error);
        }
        let (permanent_guard, switch_guard) = {
            let state = self.lock();
            (
                state.settings.connection.kill_switch
                    && !mode_is_optimizer(&state.settings.connection.mode),
                state.profile_switch_guard,
            )
        };
        let guard_result = if permanent_guard {
            self.set_network_guard(true)
        } else if switch_guard {
            self.set_idle_profile_switch_guard(false)
        } else {
            Ok(())
        };
        self.traffic.deactivate_profile();
        let mut state = self.lock();
        state.runtime = None;
        state.dns = None;
        state.outbound = None;
        state.profiles.deactivate();
        state.status.state = "idle".to_string();
        state.status.profile = None;
        state.status.since = None;
        state.status.resolver = None;
        state.status.generation = 0;
        let reason = if retry_pending {
            "Tunnel cleanup confirmed after automatic recovery"
        } else if request.force == Some(true) {
            "forced down"
        } else {
            "down requested"
        };
        if let Err(error) = guard_result {
            state.status.state = "error".into();
            state.status.last_exit_reason = Some(error.message.clone());
            push_log(&mut state, "error", error.message.clone());
            self.persist(&state)?;
            return Err(error);
        }
        state.profile_switch_guard = false;
        state.switch_endpoints.clear();
        state.status.last_exit_reason = Some(reason.to_string());
        push_log(&mut state, "info", reason);
        self.routing_logs.record(
            "info",
            "router",
            format!("router: session stopped ({reason})"),
        );
        push_event(&mut state, "down", reason);
        record_state_event(&mut state, revision, &from, "idle", reason.to_string());
        let _ = self.metrics.increment(METRIC_STATE_TRANSITIONS, &[]);
        self.persist(&state)?;
        let response = self.status_snapshot(&state);
        drop(state);
        if reconcile {
            if let Err(error) = self.reconcile_helper_for_recovery() {
                let mut state = self.lock();
                state.cleanup_pending = true;
                state.status.state = "error".to_string();
                state.status.last_exit_reason = Some(error.message.clone());
                push_event(
                    &mut state,
                    "recovery_emergency_failed",
                    error.message.clone(),
                );
                push_log(&mut state, "error", error.message.clone());
                let _ = self.persist(&state);
                return Err(error);
            }
            if !retry_pending {
                let mut state = self.lock();
                push_event(
                    &mut state,
                    "recovery_emergency_finished",
                    "Emergency recovery stopped the session and reconciled helper state."
                        .to_string(),
                );
                push_log(
                    &mut state,
                    "info",
                    "emergency recovery: session stopped and helper state reconciled".to_string(),
                );
                let _ = self.persist(&state);
            }
        }
        Ok(response)
    }

    fn reconcile_helper_for_recovery(&self) -> Result<(), DaemonError> {
        #[cfg(target_os = "windows")]
        {
            let Some(args) = self.tunnel_template.as_ref() else {
                return Ok(());
            };
            if let Err(error) = crate::driver_windows::repair_interrupted_session(args) {
                return Err(DaemonError::new(
                    "ETUNNEL",
                    format!(
                        "Emergency recovery could not clean the Windows helper state: {}",
                        redact(&format!("{error:#}"))
                    ),
                    Some(
                        "Check that the Ordonnanz helper service is running, then retry Emergency recovery.",
                    ),
                    1,
                ));
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(args) = self.tunnel_template.as_ref() {
                crate::driver::repair_interrupted_session(args).map_err(|error| {
                    DaemonError::new(
                        "ETUNNEL",
                        format!(
                            "Emergency recovery could not reconcile the Linux helper state: {}",
                            redact(&format!("{error:#}"))
                        ),
                        Some("Check that the Ordonnanz helper service is running, then retry Emergency recovery."),
                        1,
                    )
                })?;
            }
            crate::driver::recover_stale_resolver(&self.state_dir).map_err(|error| {
                DaemonError::new(
                    "EDNS",
                    format!(
                        "Emergency recovery could not restore the Linux resolver state: {}",
                        redact(&error.to_string())
                    ),
                    Some("Check resolver permissions or enter the saved DNS settings manually."),
                    1,
                )
            })?;
            ordonnanz_platform::linux_system_proxy::recover_stale(
                &ordonnanz_platform::linux_resolver::SystemResolverRunner,
                &self.state_dir,
            )
            .map_err(|error| {
                DaemonError::new(
                    "ESYSPROXY",
                    format!(
                        "Emergency recovery could not restore the Linux system proxy snapshot: {}",
                        redact(&error.to_string())
                    ),
                    Some("Check the desktop proxy settings before reconnecting."),
                    1,
                )
            })?;
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(args) = self.tunnel_template.as_ref() {
                crate::driver_macos::repair_interrupted_session(args).map_err(|error| {
                    DaemonError::new(
                        "ETUNNEL",
                        format!(
                            "Emergency recovery could not reconcile the macOS helper state: {}",
                            redact(&format!("{error:#}"))
                        ),
                        Some("Check that the Ordonnanz helper is running, then retry Emergency recovery."),
                        1,
                    )
                })?;
            }
            if self.manage_os_proxy {
                let port = self.lock().settings.connection.proxy_port;
                ordonnanz_platform::macos::MacosSystemProxy::new()
                    .clear_matching("127.0.0.1", port)
                    .map_err(|error| {
                        DaemonError::new(
                            "ESYSPROXY",
                            format!(
                                "Emergency recovery could not clear the macOS system proxy: {}",
                                redact(&error.to_string())
                            ),
                            Some("Check Network system settings before reconnecting."),
                            1,
                        )
                    })?;
            }
        }
        if let Some(args) = self.tunnel_template.as_ref() {
            use crate::recovery::engine::RecoveryRunner as _;
            let mut runner = HelperSocketRunner::new(Some(args.helper_socket.clone()));
            if let Ok(ordonnanz_ipc::Response::ServicesRestored { restored, failed }) =
                runner.request(ordonnanz_ipc::Request::RestoreRecoveryServices)
            {
                if !restored.is_empty() || !failed.is_empty() {
                    let mut state = self.lock();
                    if failed.is_empty() {
                        push_log(
                            &mut state,
                            "info",
                            format!(
                                "auto recovery restored {} stopped service(s) after disconnect",
                                restored.len()
                            ),
                        );
                    } else {
                        push_log(
                            &mut state,
                            "warn",
                            format!(
                                "auto recovery restored {} service(s) but {} could not be restarted; restart them manually",
                                restored.len(),
                                failed.len()
                            ),
                        );
                    }
                    let _ = self.persist(&state);
                }
            }
        }
        Ok(())
    }

    fn stop_platform_tunnel(&self, tunnel: PlatformTunnel) -> Result<(), DaemonError> {
        tunnel
            .stop_checked()
            .map_err(|_| self.record_tunnel_cleanup_pending())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn stop_platform_tunnel_in_background(&self, tunnel: PlatformTunnel) {
        let backend = self.clone();
        if std::thread::Builder::new()
            .name("ordonnanz-reconnect-teardown".to_string())
            .spawn(move || {
                let _ = backend.stop_platform_tunnel(tunnel);
            })
            .is_err()
        {
            let _ = self.record_tunnel_cleanup_pending();
        }
    }

    fn record_tunnel_cleanup_pending(&self) -> DaemonError {
        let error = pending_tunnel_cleanup();
        let mut state = self.lock();
        if !state.cleanup_pending {
            state.cleanup_pending = true;
            state.status.last_exit_reason = Some(error.message.clone());
            push_log(&mut state, "warn", error.message.clone());
            let _ = self.persist(&state);
        }
        error
    }

    #[cfg(target_os = "macos")]
    fn retry_macos_tunnel_cleanup(&self) -> bool {
        {
            let state = self.lock();
            if !state.cleanup_pending {
                return false;
            }
            if state.status.state == "stopping" {
                drop(state);
                let _ = self.stop_connection_inner(
                    DownRequest {
                        force: None,
                        reconcile: None,
                    },
                    true,
                );
                return true;
            }
        }
        let (Ok(_admission), Ok(_lifecycle)) =
            (self.admission.try_lock(), self.lifecycle.try_lock())
        else {
            return true;
        };
        let settings = {
            let state = self.lock();
            if !state.cleanup_pending {
                return false;
            }
            state.settings.clone()
        };
        let recovered = cleanup_interrupted_session(
            &settings,
            self.tunnel_template.as_ref(),
            self.manage_os_proxy,
            &self.state_dir,
        );
        if recovered.is_ok() {
            let mut state = self.lock();
            state.cleanup_pending = false;
            let reason = "Tunnel cleanup confirmed after automatic recovery";
            if state.status.last_exit_reason.as_deref() == Some(TUNNEL_CLEANUP_PENDING) {
                state.status.last_exit_reason = Some(reason.into());
            }
            push_log(&mut state, "info", reason);
            let _ = self.persist(&state);
        }
        true
    }

    fn prepare_up(&self, request: &UpRequest) -> Result<PreparedUp, DaemonError> {
        let optimizer = {
            let state = self.lock();
            if mode_is_optimizer(&state.settings.connection.mode) {
                Some((state.status.state.clone(), state.dns_preferences.clone()))
            } else {
                None
            }
        };
        if let Some((previous_state, dns_preferences)) = optimizer {
            let (router, dns) =
                crate::profile::optimizer_runtime_parts(&dns_preferences).map_err(|error| {
                    DaemonError::config(format!(
                        "cannot prepare Optimizer-only mode: {}",
                        redact(&format!("{error:#}"))
                    ))
                })?;
            let runtime = runtime_from_parts(
                router,
                dns.clone(),
                Default::default(),
                Default::default(),
                None,
            )
            .map_err(|error| DaemonError::config(redact(&format!("{error:#}"))))?;
            return Ok(PreparedUp {
                name: OPTIMIZER_SESSION.to_string(),
                profile_path: None,
                outbound_tag: ordonnanz_config::DIRECT_OUTBOUND.to_string(),
                outbound: None,
                dns,
                runtime,
                previous_state,
                post_quantum_warnings: Default::default(),
                switch_endpoints: None,
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                reconnect_endpoints: None,
                direct_only: true,
            });
        }
        let files = profile_files(&self.profiles_dir)?;
        let (
            name,
            previous_state,
            path,
            bypass_route,
            dns_preferences,
            proxy_only,
            routed_tunnel,
            require_hybrid,
            private_direct,
        ) = {
            let state = self.lock();
            let name =
                if let Some(name) = request.profile.as_ref().or(state.status.profile.as_ref()) {
                    name.clone()
                } else {
                    let mut known: BTreeSet<_> = files.iter().map(|(id, _)| id.as_str()).collect();
                    known.extend(
                        state
                            .profiles
                            .profiles()
                            .filter(|profile| {
                                matches!(profile.origin, ProfileOrigin::Subscription { .. })
                            })
                            .map(|profile| profile.id.as_str()),
                    );
                    state.status.last_profile.as_ref()
                    .filter(|last| known.contains(last.as_str()))
                    .cloned()
                    .or_else(|| known.first().filter(|_| known.len() == 1).map(|id| id.to_string()))
                    .ok_or_else(|| DaemonError::new(
                        "EINVAL",
                        "a profile name is required when there is zero or more than one profile",
                        Some("pass {\"profile\":\"<name>\"} or add one profile"),
                        64,
                    ))?
                };
            let path = files
                .iter()
                .find(|(candidate, _)| candidate == &name)
                .map(|(_, path)| path.clone())
                .or_else(|| subscription_profile_path_for_state(&state, &self.state_dir, &name))
                .ok_or_else(|| {
                    DaemonError::not_found(format!("profile `{name}` does not exist"))
                })?;
            let mode = state.settings.connection.mode.as_str();
            (
                name,
                state.status.state.clone(),
                path,
                state.bypass_route.clone(),
                state.dns_preferences.clone(),
                mode_uses_local_proxy(mode) && !mode_uses_tun(mode),
                cfg!(any(target_os = "linux", target_os = "macos"))
                    && mode_uses_tun(mode)
                    && mode != "native"
                    && self.tunnel_template.is_some(),
                state.settings.requires_hybrid_key_exchange(),
                state.settings.connection.private_direct.unwrap_or(true),
            )
        };
        let rule_sets_dir = self.state_dir.join("rule-sets");
        ensure_profile_rule_sets(&path, bypass_route.as_ref(), &rule_sets_dir, require_hybrid)
            .map_err(|error| {
                DaemonError::config(format!(
                    "profile `{name}` rule-sets failed: {}",
                    redact(&error.message)
                ))
            })?;
        let _ = self.traces.load_geo(self.state_dir.clone(), None, false);
        let profile = load_profile_with_options_and_dns(
            &path,
            None,
            bypass_route.as_ref(),
            Some(&rule_sets_dir),
            &dns_preferences,
            require_hybrid,
            private_direct,
        )
        .map_err(|error| {
            DaemonError::config(format!(
                "profile `{name}` is invalid: {}",
                redact(&format!("{error:#}"))
            ))
        })?;
        if (profile.outbounds.len() > 1
            || !profile.balancers.is_empty()
            || profile.observatory.is_some())
            && !routed_tunnel
            && !proxy_only
        {
            return Err(DaemonError::config(
                "this connection mode cannot activate the profile's outbound routing",
            ));
        }
        // Directory-wide reconciliation belongs to listing/import. Refresh just the
        // selected local file, including files added or edited after daemon startup.
        if path.parent() == Some(self.profiles_dir.as_path()) {
            let mut state = self.lock();
            let existing = state.profiles.get(&name);
            let candidate = profile_entry(&name, &profile, existing, &rfc3339(now_seconds()));
            if existing != Some(&candidate) {
                state.profiles.upsert(candidate).map_err(|error| {
                    DaemonError::config(format!("profile store refused `{name}`: {error}"))
                })?;
            }
        }
        let DaemonProfile {
            outbound_tag,
            outbound,
            outbounds,
            post_quantum_warnings,
            balancers,
            observatory,
            dns,
            router,
            ..
        } = profile;
        let dns_config = dns.clone();
        let runtime = runtime_from_parts(router, dns, outbounds, balancers, observatory)
            .map_err(|error| DaemonError::config(redact(&format!("{error:#}"))))?;
        Ok(PreparedUp {
            name,
            profile_path: Some(path),
            outbound_tag,
            outbound: Some(outbound),
            dns: dns_config,
            runtime,
            previous_state,
            post_quantum_warnings,
            switch_endpoints: None,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            reconnect_endpoints: None,
            direct_only: false,
        })
    }

    fn mark_starting(
        &self,
        name: &str,
        direct_only: bool,
    ) -> Result<(StatusResponse, u64), DaemonError> {
        let mut state = self.lock();
        let previous = state.status.clone();
        state.startup_stage = "preparing";
        state.startup_stage_started = Instant::now();
        state.status.state = "starting".to_string();
        state.status.profile = if direct_only {
            None
        } else {
            Some(name.to_string())
        };
        state.status.since = Some(now_seconds());
        state.status.resolver = None;
        state.status.generation = 0;
        state.status.last_exit_reason = None;
        if let Err(error) = self.persist(&state) {
            state.status = previous;
            return Err(error);
        }
        state.attempt = state.attempt.wrapping_add(1);
        self.traces.clear_game_pause();
        self.traffic.start_session();
        self.routing_logs.clear();
        let started = if direct_only {
            "router: starting optimizer-only direct session".to_string()
        } else {
            format!("router: starting profile `{name}`")
        };
        self.routing_logs.record("info", "router", started);
        let log = if direct_only {
            "starting optimizer-only direct session".to_string()
        } else {
            format!("starting profile `{name}`")
        };
        push_log(&mut state, "info", log);
        let detail = if direct_only {
            "mode=optimizer".to_string()
        } else {
            format!("profile={name}")
        };
        push_event(&mut state, "up_starting", detail);
        Ok((self.status_snapshot(&state), state.attempt))
    }

    fn fail_activation(
        &self,
        name: &str,
        error: DaemonError,
        log_message: String,
        event_kind: &str,
        direct_only: bool,
    ) -> DaemonError {
        self.traffic.deactivate_profile();
        self.routing_logs
            .record("error", "router", log_message.clone());
        let mut state = self.lock();
        state.runtime = None;
        state.dns = None;
        state.outbound = None;
        state.profiles.deactivate();
        advance_startup_stage(&mut state, "failed");
        state.status.state = "error".to_string();
        state.status.profile = if direct_only {
            None
        } else {
            Some(name.to_string())
        };
        state.status.since = Some(now_seconds());
        state.status.resolver = None;
        state.status.generation = 0;
        state.status.last_exit_reason = Some(if state.profile_switch_guard {
            format!(
                "{} · Profile switch protection is held. Retry or select Disconnect to release it.",
                error.message
            )
        } else {
            error.message.clone()
        });
        push_log(&mut state, "error", log_message);
        let detail = if direct_only {
            "mode=optimizer".to_string()
        } else {
            format!("profile={name}")
        };
        push_event(&mut state, event_kind, detail);
        if let Err(persist_error) = self.persist(&state) {
            return persist_error;
        }
        error
    }

    fn activate_prepared_inner(
        &self,
        prepared: PreparedUp,
        attempt: u64,
        automatic_reconnect: bool,
    ) -> Result<StatusResponse, DaemonError> {
        let _lifecycle = self.lifecycle_lock();
        let stop = self.stop_attempt.subscribe();
        let cancelled = || DaemonError::new("ECANCELLED", "Connection cancelled", None, 1);
        if self.lock().attempt != attempt {
            return Err(cancelled());
        }
        let PreparedUp {
            name,
            profile_path,
            outbound_tag,
            outbound,
            dns: dns_config,
            runtime,
            previous_state,
            post_quantum_warnings,
            switch_endpoints,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            reconnect_endpoints,
            direct_only,
        } = prepared;
        let runtime = Arc::new(runtime);
        let generation = runtime.generation();
        let route_label = if direct_only {
            "direct optimizer routing".to_string()
        } else if runtime.snapshot().has_balancers() {
            "balanced routing".to_string()
        } else {
            format!("outbound {outbound_tag}")
        };
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if !direct_only && let Some(endpoints) = &switch_endpoints {
            let mut state = self.lock();
            state.switch_endpoints = endpoints.clone();
            if !state.profile_switch_guard && state.tunnel.is_some() {
                state.profile_switch_guard = true;
                advance_startup_stage(&mut state, "switch_guard");
                if let Err(error) = self.persist(&state) {
                    state.profile_switch_guard = false;
                    drop(state);
                    return Err(self.fail_activation(
                        &name,
                        error,
                        "Could not record profile switch protection".into(),
                        "up_failed",
                        direct_only,
                    ));
                }
            }
            if let Some(tunnel) = &state.tunnel {
                if let Err(error) = tunnel.set_profile_switch_guard(true) {
                    let error = Self::profile_switch_guard_error(&error);
                    drop(state);
                    return Err(self.fail_activation(
                        &name,
                        error,
                        "Could not arm profile switch protection".into(),
                        "up_failed",
                        direct_only,
                    ));
                }
            }
        }

        let (old_os, old_tunnel, old_proxy, settings, bypass_route, dns_preferences, switch_guard) = {
            let mut state = self.lock();
            (
                state.os_proxy.take(),
                state.tunnel.take(),
                state.local_proxy.take(),
                state.settings.clone(),
                state.bypass_route.clone(),
                state.dns_preferences.clone(),
                state.profile_switch_guard,
            )
        };
        if let Some(old_os) = old_os {
            old_os.disable();
        }
        let cleanup = old_tunnel
            .map(|tunnel| self.stop_platform_tunnel(tunnel))
            .transpose();
        if let Some(old_proxy) = old_proxy {
            old_proxy.stop();
        }
        if let Err(error) = cleanup {
            return Err(self.fail_activation(
                &name,
                error,
                TUNNEL_CLEANUP_PENDING.into(),
                "up_failed",
                direct_only,
            ));
        }
        self.traffic.activate_profile(&name);

        let native_mode =
            !direct_only && self.ne_ipc_available && settings.connection.mode == "native";
        let tunnel_mode = mode_uses_tun(&settings.connection.mode) && !native_mode;
        let mut effective_outbound = outbound;
        if self.lock().attempt != attempt {
            return Err(cancelled());
        }
        let tunnel = if tunnel_mode {
            if let Some(template) = &self.tunnel_template {
                let mut launch = template.clone();
                launch.profile = profile_path;
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                let progress = self.clone();
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                let log_progress = self.clone();
                match start_platform_tunnel(
                    &launch,
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                    crate::driver_session::SessionOptions {
                        observer: Some(self.flow_observer()),
                        prepared: Some(crate::driver_session::PreparedSession {
                            report: Box::new(move |stage| progress.report_startup(attempt, stage)),
                            log: Box::new(move |level, message| {
                                log_progress.report_startup_log(attempt, level, message)
                            }),
                            automatic_reconnect,
                            switch_endpoints,
                            #[cfg(any(
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            ))]
                            reconnect_endpoints,
                            #[cfg(target_os = "macos")]
                            dns_timeout: Duration::from_secs(u64::from(
                                settings.connection.macos_tun_dns_timeout_secs,
                            )),
                            netstack: tun_config(&settings),
                            runtime: Arc::clone(&runtime),
                            outbound_tag: outbound_tag.clone(),
                            dns: dns_config.clone(),
                            direct_only,
                        }),
                        route_overlay: if direct_only { None } else { bypass_route },
                        rule_sets_dir: Some(self.state_dir.join("rule-sets")),
                        report_proxy_readback: false,
                        private_direct: settings.connection.private_direct.unwrap_or(true),
                        linux_networkmanager_connectivity_workaround: settings
                            .connection
                            .linux_networkmanager_connectivity_workaround,
                        dns_preferences,
                        ipv6_policy: ordonnanz_client_core::platform::Ipv6Policy::from_name(
                            &settings.connection.ipv6_policy,
                        )
                        .unwrap_or(ordonnanz_client_core::platform::Ipv6Policy::Block),
                        windows_bypass_prefixes: if direct_only {
                            Vec::new()
                        } else {
                            settings.connection.windows_bypass_prefixes.clone()
                        },
                        strict_route: settings.connection.strict_route && !direct_only,
                        #[cfg(target_os = "linux")]
                        kill_switch: !direct_only
                            && (settings.connection.kill_switch || switch_guard),
                        #[cfg(any(target_os = "macos", target_os = "windows"))]
                        kill_switch: !direct_only && settings.connection.kill_switch,
                        stop: Some(stop),
                        direct_only,
                    },
                ) {
                    Ok(tunnel) => Some(tunnel),
                    Err(error) if error.code == "ETUNNELCLEANUP" => {
                        self.record_tunnel_cleanup_pending();
                        if self.lock().attempt != attempt {
                            return Err(cancelled());
                        }
                        return Err(self.fail_activation(
                            &name,
                            error,
                            TUNNEL_CLEANUP_PENDING.into(),
                            "up_failed",
                            direct_only,
                        ));
                    }
                    Err(_) if self.lock().attempt != attempt => return Err(cancelled()),
                    Err(error) if error.code == "ENETWAIT" => {
                        self.traffic.deactivate_profile();
                        return Err(error);
                    }
                    Err(error) => {
                        let log = if direct_only {
                            format!("optimizer-only session failed to start: {}", error.message)
                        } else {
                            format!("profile `{name}` failed to start: {}", error.message)
                        };
                        return Err(self.fail_activation(
                            &name,
                            error,
                            log,
                            "up_failed",
                            direct_only,
                        ));
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        if self.lock().attempt != attempt {
            if let Some(tunnel) = tunnel {
                let _ = self.stop_platform_tunnel(tunnel);
            }
            return Err(cancelled());
        }
        if direct_only && tunnel.is_none() {
            let error = DaemonError::config(
                "Optimizer only requires the TUN helper configured for this daemon session",
            );
            return Err(self.fail_activation(
                &name,
                error,
                "Optimizer only requires the TUN helper".into(),
                "up_failed",
                true,
            ));
        }
        // Pin local proxy and test dials to the exact endpoint permitted by the helper.
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let (Some(session), Some(effective)) = (&tunnel, effective_outbound.as_mut())
            && let Some(server) = session.permit_server()
        {
            effective.pin_server(server);
        }
        if let Some(effective) = effective_outbound.as_mut() {
            mark_tunnel_outbound(effective, tunnel.is_some());
        }

        if mode_uses_local_proxy(&settings.connection.mode) {
            self.report_startup(attempt, "proxy");
        }
        let proxy = match if native_mode || direct_only {
            Ok(None)
        } else {
            start_proxy_for(
                effective_outbound.as_ref(),
                &settings,
                Some(&runtime),
                Some(self.routing_logs.sink()),
                self.traffic.sink(),
                Some(self.traffic.connection_sink()),
                Some(Arc::clone(&self.traces)),
            )
        } {
            Ok(proxy) => proxy,
            Err(error) => {
                if let Some(tunnel) = tunnel {
                    let _ = self.stop_platform_tunnel(tunnel);
                }
                let log = format!(
                    "local proxy failed to start for `{name}`: {}",
                    error.message
                );
                return Err(self.fail_activation(&name, error, log, "proxy_failed", direct_only));
            }
        };

        if self.lock().attempt != attempt {
            if let Some(proxy) = proxy {
                proxy.stop();
            }
            if let Some(tunnel) = tunnel {
                let _ = self.stop_platform_tunnel(tunnel);
            }
            return Err(cancelled());
        }
        let os_proxy = if self.manage_os_proxy
            && !native_mode
            && !direct_only
            && mode_uses_os_proxy(&settings.connection.mode)
            && proxy.is_some()
        {
            self.report_startup(attempt, "system_proxy");
            match OsProxy::enable(settings.connection.proxy_port, &self.state_dir) {
                Ok(os) => Some(os),
                Err(error) => {
                    drop(proxy);
                    if let Some(tunnel) = tunnel {
                        let _ = self.stop_platform_tunnel(tunnel);
                    }
                    let log = format!(
                        "OS system proxy failed to start for `{name}`: {}",
                        error.message
                    );
                    return Err(self.fail_activation(
                        &name,
                        error,
                        log,
                        "proxy_failed",
                        direct_only,
                    ));
                }
            }
        } else {
            None
        };

        let mut state = self.lock();
        if state.attempt != attempt {
            drop(state);
            if let Some(os_proxy) = os_proxy {
                os_proxy.disable();
            }
            if let Some(tunnel) = tunnel {
                let _ = self.stop_platform_tunnel(tunnel);
            }
            if let Some(proxy) = proxy {
                proxy.stop();
            }
            return Err(cancelled());
        }
        let pointer_revision = if direct_only {
            state.profiles.deactivate();
            0
        } else {
            match state.profiles.switch(&name) {
                Ok(pointer) => pointer.revision,
                Err(error) => {
                    drop(state);
                    if let Some(os_proxy) = os_proxy {
                        os_proxy.disable();
                    }
                    if let Some(tunnel) = tunnel {
                        let _ = self.stop_platform_tunnel(tunnel);
                    }
                    drop(proxy);
                    let daemon_error = DaemonError::config(format!(
                        "profile store refused switch to `{name}`: {error}"
                    ));
                    let log = format!("profile `{name}` failed to start: {}", daemon_error.message);
                    return Err(self.fail_activation(
                        &name,
                        daemon_error,
                        log,
                        "up_failed",
                        direct_only,
                    ));
                }
            }
        };

        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if !direct_only && switch_guard {
            let finished = if cfg!(target_os = "linux") && settings.connection.kill_switch {
                Ok(())
            } else {
                tunnel
                    .as_ref()
                    .context("the new tunnel is unavailable")
                    .and_then(|tunnel| tunnel.set_profile_switch_guard(false))
            };
            if let Err(error) = finished {
                drop(state);
                if let Some(os_proxy) = os_proxy {
                    os_proxy.disable();
                }
                if let Some(tunnel) = tunnel {
                    let _ = self.stop_platform_tunnel(tunnel);
                }
                if let Some(proxy) = proxy {
                    proxy.stop();
                }
                return Err(self.fail_activation(
                    &name,
                    Self::profile_switch_guard_error(&error),
                    "Could not finish profile switch protection".into(),
                    "up_failed",
                    false,
                ));
            }
            state.profile_switch_guard = false;
            state.switch_endpoints.clear();
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Some(active) = tunnel.as_ref() {
            if !state.settings.connection.kill_switch {
                active
                    .domain_routes()
                    .sync_persistent(&state.optimizer_direct_domains, Some(generation));
            }
        }
        state.tunnel = tunnel;
        state.local_proxy = proxy;
        state.os_proxy = os_proxy;
        self.traces.clear_observed();
        state.runtime = Some(Arc::clone(&runtime));
        state.dns = Some(dns_config);
        state.outbound = effective_outbound;
        advance_startup_stage(&mut state, "active");
        state.status.state = "active".to_string();
        state.status.profile = if direct_only {
            None
        } else {
            Some(name.clone())
        };
        state.status.since = Some(now_seconds());
        state.status.resolver = Some("captured-local".to_string());
        state.status.last_exit_reason = None;
        if !direct_only {
            state.status.last_profile = Some(name.clone());
        }
        state.status.generation = generation;
        if direct_only {
            push_log(
                &mut state,
                "info",
                format!("optimizer-only session activated ({route_label})"),
            );
            self.routing_logs.record(
                "info",
                "router",
                format!("router: optimizer-only session connected ({route_label})"),
            );
            push_event(&mut state, "up", "mode=optimizer".to_string());
            record_state_event(
                &mut state,
                pointer_revision,
                &previous_state,
                "active",
                "mode=optimizer".to_string(),
            );
        } else {
            push_log(
                &mut state,
                "info",
                format!("profile `{name}` activated ({route_label})"),
            );
            self.routing_logs.record(
                "info",
                "router",
                format!("router: profile `{name}` connected ({route_label})"),
            );
            for warning in post_quantum_warnings {
                push_log(&mut state, "warning", warning);
                push_event(&mut state, "security_warning", warning);
            }
            push_event(&mut state, "up", format!("profile={name}"));
            record_state_event(
                &mut state,
                pointer_revision,
                &previous_state,
                "active",
                format!("profile={name}"),
            );
            let _ = self.metrics.increment(METRIC_PROFILE_SWITCHES, &[]);
        }
        let _ = self.metrics.increment(METRIC_STATE_TRANSITIONS, &[]);
        self.persist(&state)?;
        Ok(self.live_status(&state))
    }

    fn sync_metrics(&self, state: &ControlState) {
        let _ = self.metrics.set(
            METRIC_ACTIVE,
            &[],
            u64::from(state.status.state == "active"),
        );
        let _ = self
            .metrics
            .set(METRIC_GENERATION, &[], state.status.generation);
        let _ = self
            .metrics
            .set(METRIC_CONFIG_GENERATION, &[], state.config_generation);
        let _ = self.metrics.set(
            METRIC_PROFILES,
            &[],
            state.profiles.profiles().count() as u64,
        );
        let _ = self
            .metrics
            .set(METRIC_EVENTS, &[], state.event_log.snapshot().events);
        let (bytes_up, bytes_down) = self.traffic.snapshot();
        let _ = self.metrics.set(METRIC_BYTES_UP, &[], bytes_up);
        let _ = self.metrics.set(METRIC_BYTES_DOWN, &[], bytes_down);
    }

    fn persist_profile_change(
        &self,
        state: &mut ControlState,
        log: String,
        kind: &str,
        detail: String,
    ) -> Result<(), DaemonError> {
        let previous_history = (
            state.logs.clone(),
            state.events.clone(),
            state.event_log.clone(),
        );
        push_log(state, "info", log);
        push_event(state, kind, detail);
        if let Err(error) = self.persist(state) {
            (state.logs, state.events, state.event_log) = previous_history;
            return Err(error);
        }
        Ok(())
    }

    fn persist(&self, state: &ControlState) -> Result<(), DaemonError> {
        self.sync_metrics(state);
        let persisted = PersistedState {
            optimizer_direct_domains: state.optimizer_direct_domains.clone(),
            optimizer_profile: state.optimizer_profile,
            game_preferences: state.game_preferences.clone(),
            custom_apps: state.custom_apps.clone(),
            traffic_priority: state.traffic_priority,
            optimizer_auto_categories: state.optimizer_auto_categories.clone(),
            cleanup_pending: state.cleanup_pending,
            profile_switch_guard: state.profile_switch_guard,
            schema: STATE_SCHEMA,
            status: self.status_snapshot(state),
            profiles: state.profiles.clone(),
            profile_groups: state.profile_groups.clone(),
            local_profile_groups: state.local_profile_groups.clone(),
            subscription_groups: state.subscription_groups.clone(),
            subscriptions: state.subscriptions.clone(),
            logs: state.logs.clone(),
            events: state.events.clone(),
            routing_logs: self.routing_logs.snapshot(),
            event_log: state.event_log.clone(),
            config_generation: state.config_generation,
            applied_config: state.applied_config.clone(),
            bypass_route: state.bypass_route.clone(),
            metrics: self.metrics.export(),
            settings: state.settings.clone(),
            dns_preferences: state.dns_preferences.clone(),
            traffic: self.traffic.persisted_snapshot(),
        };
        let mut rendered = serde_json::to_string_pretty(&persisted).map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot encode daemon state: {error}"),
                None,
                1,
            )
        })?;
        rendered.push('\n');
        let temporary = self.state_dir.join(format!("{STATE_FILE_NAME}.tmp"));
        let _ = std::fs::remove_file(&temporary);
        let mut file = crate::fs_secure::create_private_file(&temporary).map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot create {}: {error}", temporary.display()),
                None,
                1,
            )
        })?;
        file.write_all(rendered.as_bytes()).map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot write {}: {error}", temporary.display()),
                None,
                1,
            )
        })?;
        file.sync_all().map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot sync {}: {error}", temporary.display()),
                None,
                1,
            )
        })?;
        drop(file);
        std::fs::rename(&temporary, &self.state_path).map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot replace {}: {error}", self.state_path.display()),
                None,
                1,
            )
        })?;
        Ok(())
    }
}

fn new_metrics() -> MetricsRegistry {
    let metrics = MetricsRegistry::new();
    let _ = metrics.register_counter(
        METRIC_STATE_TRANSITIONS,
        "Daemon lifecycle state transitions.",
    );
    let _ = metrics.register_counter(
        METRIC_CONFIG_APPLIES,
        "Configurations applied through the daemon.",
    );
    let _ = metrics.register_counter(
        METRIC_PROFILE_SWITCHES,
        "Profile switches performed by the daemon.",
    );
    let _ = metrics.register_gauge(METRIC_ACTIVE, "1 when a profile runtime is active, else 0.");
    let _ = metrics.register_gauge(METRIC_GENERATION, "Active runtime generation.");
    let _ = metrics.register_gauge(
        METRIC_CONFIG_GENERATION,
        "Applied configuration generation.",
    );
    let _ = metrics.register_gauge(METRIC_PROFILES, "Profiles tracked in the ProfileStore.");
    let _ = metrics.register_gauge(METRIC_EVENTS, "Monitoring events recorded.");
    let _ = metrics.register_gauge(METRIC_BYTES_UP, "Aggregate client bytes up.");
    let _ = metrics.register_gauge(METRIC_BYTES_DOWN, "Aggregate client bytes down.");
    metrics
}

const CLEANUP_PENDING: &str = "Interrupted connection cleanup failed. Check the helper and network permissions, then retry Emergency recovery.";
const TUNNEL_CLEANUP_PENDING: &str =
    "Tunnel cleanup could not be confirmed. The core will retry automatically.";

fn pending_tunnel_cleanup() -> DaemonError {
    DaemonError::new("ETUNNELCLEANUP", TUNNEL_CLEANUP_PENDING, None, 1)
}

fn ensure_cleanup_complete(state: &ControlState) -> Result<(), DaemonError> {
    if state.cleanup_pending {
        let message = if cfg!(target_os = "macos") {
            TUNNEL_CLEANUP_PENDING
        } else {
            CLEANUP_PENDING
        };
        return Err(DaemonError::new("EBUSY", message, None, 1));
    }
    Ok(())
}

fn cleanup_interrupted_session(
    settings: &SettingsDocument,
    template: Option<&UpArgs>,
    manage_os_proxy: bool,
    state_dir: &Path,
) -> Result<(), DaemonError> {
    #[cfg(target_os = "linux")]
    if template.is_some() && mode_uses_tun(&settings.connection.mode) {
        crate::driver::recover_stale_resolver(state_dir)
            .map_err(|_| DaemonError::new("EDNS", CLEANUP_PENDING, None, 1))?;
    }
    #[cfg(target_os = "linux")]
    if manage_os_proxy && mode_uses_os_proxy(&settings.connection.mode) {
        ordonnanz_platform::linux_system_proxy::recover_stale(
            &ordonnanz_platform::linux_resolver::SystemResolverRunner,
            state_dir,
        )
        .map_err(|_| DaemonError::new("ESYSPROXY", CLEANUP_PENDING, None, 1))?;
    }
    #[cfg(target_os = "linux")]
    if mode_uses_tun(&settings.connection.mode) {
        if let Some(args) = template {
            crate::driver::repair_interrupted_session(args)
                .map_err(|_| DaemonError::new("ETUNNEL", CLEANUP_PENDING, None, 1))?;
        }
    }
    #[cfg(target_os = "windows")]
    if manage_os_proxy && mode_uses_os_proxy(&settings.connection.mode) {
        ordonnanz_platform::windows_system_proxy::recover_stale(state_dir)
            .map_err(|_| DaemonError::new("ESYSPROXY", CLEANUP_PENDING, None, 1))?;
    }
    #[cfg(target_os = "windows")]
    if mode_uses_tun(&settings.connection.mode) {
        if let Some(args) = template {
            crate::driver_windows::repair_interrupted_session(args)
                .map_err(|_| DaemonError::new("ETUNNEL", CLEANUP_PENDING, None, 1))?;
        }
    }
    #[cfg(target_os = "macos")]
    if matches!(
        settings.connection.mode.as_str(),
        "tun" | "tun+system-proxy" | "tun+local-proxy" | "optimizer"
    ) {
        if let Some(args) = template {
            crate::driver_macos::repair_interrupted_session(args)
                .map_err(|_| pending_tunnel_cleanup())?;
        }
    }
    #[cfg(target_os = "macos")]
    if manage_os_proxy && mode_uses_os_proxy(&settings.connection.mode) {
        ordonnanz_platform::macos::MacosSystemProxy::new()
            .clear_matching("127.0.0.1", settings.connection.proxy_port)
            .map_err(|_| DaemonError::new("ESYSPROXY", CLEANUP_PENDING, None, 1))?;
    }
    let _ = (settings, template, manage_os_proxy, state_dir);
    Ok(())
}

fn fresh_state() -> ControlState {
    ControlState {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        pending_domains: Default::default(),
        optimizer_direct_domains: BTreeSet::new(),
        optimizer_profile: Default::default(),
        game_preferences: BTreeMap::new(),
        custom_apps: BTreeMap::new(),
        traffic_priority: TrafficPrioritySettings::default(),
        optimizer_auto_categories: default_optimizer_auto_categories(),
        cleanup_pending: false,
        profile_switch_guard: false,
        switch_endpoints: BTreeMap::new(),
        attempt: 0,
        startup_stage: "preparing",
        startup_stage_started: Instant::now(),
        status: StatusResponse {
            state: "idle".to_string(),
            ..StatusResponse::default()
        },
        runtime: None,
        dns: None,
        dns_preferences: DnsPreferences::default(),
        applied_config: None,
        bypass_route: None,
        config_generation: 0,
        profiles: ProfileStore::new(),
        profile_groups: vec!["local".to_string()],
        local_profile_groups: BTreeMap::new(),
        subscription_groups: Vec::new(),
        subscriptions: Vec::new(),
        subscription_cancels: HashMap::new(),
        event_log: EventLog::new(512),
        logs: Vec::new(),
        events: Vec::new(),
        settings: SettingsDocument::default(),
        outbound: None,
        test_jobs: Vec::new(),
        next_test_id: 1,
        bypass_jobs: BTreeMap::new(),
        next_bypass_job_id: 1,
        tunnel: None,
        local_proxy: None,
        os_proxy: None,
    }
}

fn load_persisted(path: &Path) -> Result<PersistedState> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut persisted: PersistedState = serde_json::from_str(&text)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    if persisted.schema != STATE_SCHEMA {
        anyhow::bail!(
            "unsupported daemon state schema {} (expected {STATE_SCHEMA})",
            persisted.schema
        );
    }
    persisted.settings.shortcuts.migrate_legacy_sidebar();
    Ok(persisted)
}

fn normalized_optimizer_host(value: &str) -> String {
    value.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn normalized_custom_name(value: &str) -> Result<String, DaemonError> {
    let name = value.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err(DaemonError::invalid("Check the custom app name"));
    }
    Ok(name.to_string())
}

fn normalized_custom_process(value: &str) -> Result<String, DaemonError> {
    let trimmed = value.trim();
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    let process = lower
        .strip_suffix(".exe")
        .unwrap_or(&lower)
        .trim()
        .to_string();
    if process.is_empty() || process.chars().count() > 120 || process.chars().any(char::is_control)
    {
        return Err(DaemonError::invalid("Check the custom app executable name"));
    }
    Ok(process)
}

fn normalized_custom_destination(value: &str) -> Result<String, DaemonError> {
    let destination = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if destination.is_empty()
        || destination.len() > 253
        || destination.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#' | '*')
        })
        || !destination
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(DaemonError::invalid("Check the observed destination"));
    }
    Ok(destination)
}

/// Apply one explicit user operation on the persisted custom app map.
fn apply_custom_app_action(
    apps: &mut BTreeMap<String, CustomApp>,
    action: CustomAppAction,
) -> Result<(), DaemonError> {
    let id = action
        .id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match action.action.as_str() {
        "save" => {
            if let Some(existing_id) = id {
                let Some(app) = apps.get_mut(existing_id) else {
                    return Err(DaemonError::invalid("Unknown custom app"));
                };
                if let Some(name) = action.name.as_deref() {
                    app.name = normalized_custom_name(name)?;
                }
                if let Some(process) = action.process.as_deref() {
                    app.process = normalized_custom_process(process)?;
                }
                if let Some(route) = action.route {
                    app.route = route;
                }
            } else {
                let name = normalized_custom_name(
                    action
                        .name
                        .as_deref()
                        .ok_or_else(|| DaemonError::invalid("Custom app name is required"))?,
                )?;
                let process =
                    normalized_custom_process(action.process.as_deref().ok_or_else(|| {
                        DaemonError::invalid("Custom app executable is required")
                    })?)?;
                let id = format!("custom:{name}");
                if apps.contains_key(&id) {
                    return Err(DaemonError::invalid(
                        "A custom app with this name already exists",
                    ));
                }
                if apps.len() >= 64 {
                    return Err(DaemonError::invalid("The 64 custom app limit was reached"));
                }
                apps.insert(
                    id.clone(),
                    CustomApp {
                        id,
                        name,
                        process,
                        route: action.route.unwrap_or_default(),
                        rules: Vec::new(),
                    },
                );
            }
        }
        "remove" => {
            let id = id.ok_or_else(|| DaemonError::invalid("Custom app id is required"))?;
            if apps.remove(id).is_none() {
                return Err(DaemonError::invalid("Unknown custom app"));
            }
        }
        "add_rule" => {
            let id = id.ok_or_else(|| DaemonError::invalid("Custom app id is required"))?;
            let app = apps
                .get_mut(id)
                .ok_or_else(|| DaemonError::invalid("Unknown custom app"))?;
            let destination = normalized_custom_destination(
                action
                    .destination
                    .as_deref()
                    .ok_or_else(|| DaemonError::invalid("Observed destination is required"))?,
            )?;
            let route = match action.route {
                Some(route @ (CustomAppRoute::Direct | CustomAppRoute::Vpn)) => route,
                _ => {
                    return Err(DaemonError::invalid(
                        "Choose direct or VPN for this destination",
                    ));
                }
            };
            if let Some(rule) = app
                .rules
                .iter_mut()
                .find(|rule| rule.destination == destination)
            {
                rule.route = route;
            } else {
                if app.rules.len() >= 32 {
                    return Err(DaemonError::invalid(
                        "The 32 destination rule limit was reached",
                    ));
                }
                app.rules.push(CustomDestinationRule { destination, route });
            }
        }
        "remove_rule" => {
            let id = id.ok_or_else(|| DaemonError::invalid("Custom app id is required"))?;
            let app = apps
                .get_mut(id)
                .ok_or_else(|| DaemonError::invalid("Unknown custom app"))?;
            let destination = normalized_custom_destination(
                action
                    .destination
                    .as_deref()
                    .ok_or_else(|| DaemonError::invalid("Observed destination is required"))?,
            )?;
            let before = app.rules.len();
            app.rules.retain(|rule| rule.destination != destination);
            if app.rules.len() == before {
                return Err(DaemonError::invalid("Unknown destination rule"));
            }
        }
        _ => return Err(DaemonError::invalid("Unknown custom app action")),
    }
    Ok(())
}

fn json_string_list(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(normalized_optimizer_host)
            .filter(|item| !item.is_empty())
            .collect(),
        Some(serde_json::Value::String(item)) => {
            let item = normalized_optimizer_host(item);
            (!item.is_empty()).then_some(item).into_iter().collect()
        }
        _ => Vec::new(),
    }
}

fn optimizer_direct_rule_covers(rule: &serde_json::Value, host: &str, subdomains: bool) -> bool {
    if rule.get("outbound").and_then(serde_json::Value::as_str)
        != Some(ordonnanz_config::DIRECT_OUTBOUND)
    {
        return false;
    }
    let exact = json_string_list(rule.get("domain"));
    let suffixes = json_string_list(rule.get("domain_suffix"));
    let suffix_covered = suffixes
        .iter()
        .any(|suffix| host == suffix || host.ends_with(&format!(".{suffix}")));
    suffix_covered || (!subdomains && exact.iter().any(|candidate| candidate == host))
}

fn optimizer_direct_rule_is_exact(rule: &serde_json::Value, host: &str) -> bool {
    if rule.get("outbound").and_then(serde_json::Value::as_str)
        != Some(ordonnanz_config::DIRECT_OUTBOUND)
    {
        return false;
    }
    let Some(object) = rule.as_object() else {
        return false;
    };
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    if keys == BTreeSet::from(["domain", "outbound"]) {
        return json_string_list(rule.get("domain")) == [host.to_string()];
    }
    if keys == BTreeSet::from(["domain_suffix", "outbound"]) {
        return json_string_list(rule.get("domain_suffix")) == [host.to_string()];
    }
    false
}

/// Add missing direct rules for domains saved separately by Optimizer.
fn ensure_optimizer_direct_rules(
    config: &mut serde_json::Value,
    domains: &BTreeSet<String>,
) -> Result<usize, DaemonError> {
    if domains.is_empty() {
        return Ok(0);
    }
    let Some(object) = config.as_object_mut() else {
        return Ok(0);
    };
    let route = object
        .entry("route".to_string())
        .or_insert_with(|| serde_json::json!({}));
    let Some(route) = route.as_object_mut() else {
        return Ok(0);
    };
    let rules = route
        .entry("rules".to_string())
        .or_insert_with(|| serde_json::json!([]));
    let Some(rules) = rules.as_array_mut() else {
        return Ok(0);
    };
    let rows = crate::tun_routing::downloads::direct_domain_rows(domains);
    let mut added = 0;
    for row in rows.as_array().into_iter().flatten() {
        let Some(host) = row
            .get("host")
            .and_then(serde_json::Value::as_str)
            .map(normalized_optimizer_host)
        else {
            continue;
        };
        let subdomains = row
            .get("subdomains")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if rules
            .iter()
            .any(|rule| optimizer_direct_rule_covers(rule, &host, subdomains))
        {
            continue;
        }
        rules.push(if subdomains {
            serde_json::json!({"domain_suffix": [host], "outbound": ordonnanz_config::DIRECT_OUTBOUND})
        } else {
            serde_json::json!({"domain": [host], "outbound": ordonnanz_config::DIRECT_OUTBOUND})
        });
        added += 1;
    }
    Ok(added)
}

/// Remove direct rules created for a domain removed from Optimizer.
fn remove_optimizer_direct_rules(config: &mut serde_json::Value, host: &str) -> bool {
    let host = normalized_optimizer_host(host);
    let Some(rules) = config
        .pointer_mut("/route/rules")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return false;
    };
    let before = rules.len();
    rules.retain(|rule| !optimizer_direct_rule_is_exact(rule, &host));
    rules.len() != before
}

fn collect_standard_rule_set_tags_from_route(route: &RouteConfig, tags: &mut Vec<String>) {
    for rule in &route.rules {
        tags.extend(rule.geosite.iter().cloned());
        tags.extend(rule.geoip.iter().cloned());
    }
}

fn collect_standard_rule_set_tags_from_config(config: &serde_json::Value, tags: &mut Vec<String>) {
    let Some(rules) = config
        .get("route")
        .and_then(|route| route.get("rules"))
        .and_then(serde_json::Value::as_array)
    else {
        return;
    };
    for rule in rules {
        for field in ["geosite", "geoip"] {
            match rule.get(field) {
                Some(serde_json::Value::String(tag)) => tags.push(tag.clone()),
                Some(serde_json::Value::Array(items)) => tags.extend(
                    items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string),
                ),
                _ => {}
            }
        }
    }
}

fn ensure_profile_rule_sets(
    path: &Path,
    overlay: Option<&RouteConfig>,
    rule_sets_dir: &Path,
    mut require_hybrid: bool,
) -> Result<(), DaemonError> {
    let mut tags = Vec::new();
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(validated) = ordonnanz_config::load_str(&raw) {
            collect_standard_rule_set_tags_from_route(&validated.config().route, &mut tags);
            require_hybrid |= validated.config().requires_hybrid_key_exchange();
        }
    }
    if let Some(route) = overlay {
        collect_standard_rule_set_tags_from_route(route, &mut tags);
    }
    crate::routing_bypass::ensure_standard_rule_sets(rule_sets_dir, &tags, require_hybrid)
        .map_err(|error| {
            DaemonError::config(redact(&format!("cannot load profile rule-sets: {error}")))
        })?;
    Ok(())
}

fn load_subscription_seed(state_dir: &Path, groups: &mut Vec<SubscriptionGroup>) -> Result<()> {
    let seed_path = state_dir.join("subscriptions.json");
    if !seed_path.exists() {
        return Ok(());
    }
    let text = std::fs::read_to_string(&seed_path)
        .with_context(|| format!("cannot read {}", seed_path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("invalid JSON in {}", seed_path.display()))?;
    let parsed: Vec<SubscriptionGroup> = match value {
        serde_json::Value::Array(_) => serde_json::from_value(value)?,
        serde_json::Value::Object(ref object) if object.contains_key("groups") => {
            serde_json::from_value(object.get("groups").cloned().unwrap_or_default())?
        }
        _ => anyhow::bail!("subscriptions.json must be an array or an object with groups"),
    };
    *groups = parsed;
    Ok(())
}

fn recover_runtime(
    path: &Path,
    name: &str,
    generation: u64,
    store: &mut ProfileStore,
    bypass_route: Option<&RouteConfig>,
    rule_sets_dir: &Path,
    dns_policy: (&DnsPreferences, bool, bool),
) -> Result<(Runtime, PipelineConfig, OutboundConfig)> {
    let profile = load_profile_with_options_and_dns(
        path,
        None,
        bypass_route,
        Some(rule_sets_dir),
        dns_policy.0,
        dns_policy.1,
        dns_policy.2,
    )?;
    let DaemonProfile {
        outbound,
        outbounds,
        balancers,
        observatory,
        dns,
        router,
        ..
    } = profile;
    let dns_config = dns.clone();
    let runtime = runtime_from_parts(
        router.with_generation(generation.max(1)),
        dns,
        outbounds,
        balancers,
        observatory,
    )?;
    let current_matches = store
        .current_pointer()
        .is_some_and(|pointer| pointer.id == name);
    if !current_matches {
        store.switch(name)?;
    }
    if store.get(name).is_none() {
        anyhow::bail!("recovered profile `{name}` is not in the profile store");
    }
    Ok((runtime, dns_config, outbound))
}

fn sync_profile_store(
    store: &mut ProfileStore,
    directory: &Path,
    timestamp: &str,
) -> Result<(), DaemonError> {
    let files = profile_files(directory)?;
    let mut seen = BTreeSet::new();
    for (name, path) in &files {
        let Ok(loaded) = load_profile(path, None) else {
            continue;
        };
        seen.insert(name.clone());
        let existing = store.get(name).cloned();
        let candidate = profile_entry(name, &loaded, existing.as_ref(), timestamp);
        if existing.as_ref() != Some(&candidate) {
            store.upsert(candidate).map_err(|error| {
                DaemonError::config(format!("profile store refused `{name}`: {error}"))
            })?;
        }
    }
    let stale: Vec<String> = store
        .profiles()
        .filter(|profile| {
            !seen.contains(&profile.id)
                && !matches!(profile.origin, ProfileOrigin::Subscription { .. })
        })
        .map(|profile| profile.id.clone())
        .collect();
    for id in stale {
        let _ = store.remove(&id);
    }
    Ok(())
}

fn profile_entry(
    name: &str,
    loaded: &DaemonProfile,
    existing: Option<&Profile>,
    timestamp: &str,
) -> Profile {
    let kind = loaded.outbound.kind();
    let uuid = loaded
        .outbound
        .as_vless()
        .map(|config| config.uuid.as_str())
        .or_else(|| {
            loaded
                .outbound
                .as_proxy()
                .and_then(|config| config.proxy_uuid.as_deref())
        });
    let mut fields = BTreeMap::new();
    if let Some(uuid) = uuid {
        fields.insert(
            "uuid".to_string(),
            serde_json::Value::String(uuid.to_owned()),
        );
    }
    if let Some(config) = loaded.outbound.as_proxy() {
        for (field, value) in [
            ("method", config.method.as_ref()),
            ("username", config.username.as_ref()),
            ("password", config.password.as_ref()),
        ] {
            if let Some(value) = value {
                fields.insert(field.to_string(), serde_json::Value::String(value.clone()));
            }
        }
    }
    fields.insert(
        "outbound_tag".to_string(),
        serde_json::Value::String(loaded.route_target().to_string()),
    );
    if let Some(existing) = existing {
        if existing.kind == kind
            && existing.outbound.server == loaded.outbound.server()
            && existing.outbound.port == loaded.outbound.port()
            && existing.outbound.fields == fields
        {
            return existing.clone();
        }
    }
    Profile {
        id: name.to_string(),
        group: existing.map_or_else(|| "local".to_string(), |profile| profile.group.clone()),
        kind: kind.to_string(),
        engine: ENGINE.to_string(),
        outbound: ProfileOutbound {
            server: loaded.outbound.server().to_owned(),
            port: loaded.outbound.port(),
            fields,
        },
        routing_profile: None,
        dns_profile: None,
        chain: existing.map_or_else(Vec::new, |profile| profile.chain.clone()),
        revision: existing.map_or(1, |profile| profile.revision.saturating_add(1)),
        updated_at: timestamp.to_string(),
        origin: ProfileOrigin::Manual,
        pinned: existing.is_some_and(|profile| profile.pinned),
        last_test: if existing.is_some_and(|profile| {
            profile.outbound.server == loaded.outbound.server()
                && profile.outbound.port == loaded.outbound.port()
        }) {
            existing.and_then(|profile| profile.last_test.clone())
        } else {
            None
        },
    }
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn dns_route_disposition(outbound: &str) -> RouteDisposition {
    if outbound == "direct" {
        RouteDisposition::Direct
    } else if outbound == "reject" {
        RouteDisposition::Blocked
    } else {
        RouteDisposition::Proxy
    }
}

fn dns_route_stage_label(stage: TraceStage) -> &'static str {
    match stage {
        TraceStage::Domain => "domain",
        TraceStage::Ip => "ip",
        TraceStage::Final => "final",
    }
}

fn dns_resolver_options(udp_available: bool, bypass_iran: bool) -> Vec<DnsResolverOptionView> {
    let mut options = Vec::with_capacity(REMOTE_DNS_PRESETS.len() + LOCAL_DNS_PRESETS.len() + 2);
    for preset in &REMOTE_DNS_PRESETS {
        let available = preset.protocol != "udp" || udp_available;
        options.push(DnsResolverOptionView {
            id: preset.id.to_string(),
            label: preset.label.to_string(),
            scope: "remote".to_string(),
            address: preset.address.to_string(),
            protocol: preset.protocol.to_string(),
            available,
            note: (!available).then(|| {
                "The active profile cannot carry UDP DNS; choose a DoH/DoT resolver or Automatic."
                    .to_string()
            }),
        });
    }
    for preset in &LOCAL_DNS_PRESETS {
        options.push(DnsResolverOptionView {
            id: preset.id.to_string(),
            label: preset.label.to_string(),
            scope: "local".to_string(),
            address: preset.address.to_string(),
            protocol: preset.protocol.to_string(),
            available: true,
            note: None,
        });
    }
    for resolver in crate::resolver_catalog::RESOLVERS.iter() {
        let local = resolver.country == "IR";
        if local && !bypass_iran {
            continue;
        }
        let scope = if local { "local" } else { "remote" };
        for &ip in &resolver.addresses {
            let address = format!("udp://{}", std::net::SocketAddr::new(ip, 53));
            if options
                .iter()
                .any(|option| option.scope == scope && option.address == address)
            {
                continue;
            }
            options.push(DnsResolverOptionView {
                id: address.clone(),
                label: format!("{} ({ip})", resolver.name),
                scope: scope.to_string(),
                address,
                protocol: "udp".to_string(),
                available: local || udp_available,
                note: (!local && !udp_available).then(|| {
                    "This profile needs an encrypted DNS resolver or Automatic.".to_string()
                }),
            });
        }
    }
    for (name, host) in [
        ("UncensoredDNS Anycast", "anycast.uncensoreddns.org"),
        ("UncensoredDNS Denmark", "unicast.uncensoreddns.org"),
    ] {
        let address = format!("https://{host}/dns-query");
        options.push(DnsResolverOptionView {
            id: address.clone(),
            label: format!("{name} DoH"),
            scope: "remote".to_string(),
            address,
            protocol: "doh".to_string(),
            available: true,
            note: None,
        });
    }
    for scope in ["remote", "local"] {
        options.push(DnsResolverOptionView {
            id: "custom".to_string(),
            label: "Custom DNS".to_string(),
            scope: scope.to_string(),
            address: String::new(),
            protocol: "custom".to_string(),
            available: true,
            note: None,
        });
    }
    options
}

fn dns_server_views(servers: &[Server]) -> Vec<DnsServerView> {
    servers
        .iter()
        .map(|server| DnsServerView {
            tag: server.tag.clone(),
            address: server.address.clone(),
            path: server_path_label(server, RouteDisposition::Proxy).to_string(),
        })
        .collect()
}

fn dns_rule_views(rules: &[ordonnanz_dns::Rule]) -> Vec<DnsRuleView> {
    rules
        .iter()
        .map(|rule| DnsRuleView {
            server: rule.server.clone(),
            domain_suffix: rule.domain_suffix.clone(),
            domain_keyword: rule.domain_keyword.clone(),
        })
        .collect()
}

fn dns_local_server_tag(servers: &[Server]) -> Option<String> {
    servers
        .iter()
        .find(|server| server_path_label(server, RouteDisposition::Proxy) == "local")
        .map(|server| server.tag.clone())
}

fn dns_remote_server_tag(servers: &[Server], final_server: Option<&str>) -> Option<String> {
    let tunnel = |server: &&Server| server_path_label(server, RouteDisposition::Proxy) == "tunnel";
    if let Some(final_server) = final_server {
        if let Some(server) = servers.iter().find(|server| server.tag == final_server) {
            if tunnel(&server) {
                return Some(final_server.to_string());
            }
        }
    }
    servers.iter().find(tunnel).map(|server| server.tag.clone())
}

fn query_local_dns_servers() -> Vec<std::net::SocketAddr> {
    #[cfg(target_os = "linux")]
    let servers = ordonnanz_platform::linux_resolver::system_dns_servers(
        &ordonnanz_platform::linux_resolver::SystemResolverRunner,
    );
    #[cfg(target_os = "macos")]
    let servers = ordonnanz_platform::macos::system_dns_servers().unwrap_or_default();
    #[cfg(target_os = "windows")]
    let servers = ordonnanz_platform::windows::system_dns_servers().unwrap_or_default();
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let servers: Vec<IpAddr> = Vec::new();
    servers
        .into_iter()
        .map(|address| std::net::SocketAddr::new(address, 53))
        .collect()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn rfc3339(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3_600,
        (remainder % 3_600) / 60,
        remainder % 60
    )
}

fn redact(message: &str) -> String {
    ordonnanz_observe::redaction::redact(message)
}

fn push_log(state: &mut ControlState, level: &str, message: impl Into<String>) {
    state.logs.push(LogEntry {
        at: now_seconds(),
        level: level.to_string(),
        message: message.into(),
    });
    if state.logs.len() > MAX_LOG_ENTRIES {
        state.logs.remove(0);
    }
}

fn advance_startup_stage(state: &mut ControlState, next: &'static str) {
    if state.status.state != "starting" || state.startup_stage == next {
        return;
    }
    let now = Instant::now();
    let elapsed = now.duration_since(state.startup_stage_started).as_millis();
    let stage = state.startup_stage;
    push_log(
        state,
        "info",
        format!("connection startup: {stage} took {elapsed} ms, next={next}"),
    );
    state.startup_stage = next;
    state.startup_stage_started = now;
}

fn push_event(state: &mut ControlState, kind: &str, detail: impl Into<String>) {
    let at = now_seconds();
    let detail = detail.into();
    let revision = state
        .profiles
        .current_pointer()
        .map_or(0, |pointer| pointer.revision);
    let _ = state.event_log.record(
        rfc3339(at),
        revision,
        Event::Daemon {
            kind: kind.to_string(),
            detail: detail.clone(),
        },
    );
    state.events.push(EventEntry {
        at,
        kind: kind.to_string(),
        detail,
    });
    if state.events.len() > MAX_LOG_ENTRIES {
        state.events.remove(0);
    }
}

fn record_state_event(
    state: &mut ControlState,
    revision: u64,
    from: &str,
    to: &str,
    reason: String,
) {
    let timestamp = rfc3339(now_seconds());
    let _ = state.event_log.record(
        timestamp,
        revision,
        Event::State {
            from: from.to_string(),
            to: to.to_string(),
            reason,
        },
    );
}

fn default_control_endpoint() -> PathBuf {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|home| home.join(".local/state")));
    let user = std::env::var("USERNAME")
        .ok()
        .or_else(|| std::env::var("USER").ok());
    ordonnanz_control::daemon::control_endpoint(
        runtime.as_deref(),
        state.as_deref(),
        home.as_deref(),
        std::env::var("USERDOMAIN").ok().as_deref(),
        user.as_deref(),
    )
}

fn default_profiles_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let home = std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let roaming = std::env::var_os("APPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Roaming"));
        roaming.join("ordonnanz").join("profiles")
    }
    #[cfg(not(windows))]
    {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        config.join("ordonnanz/profiles")
    }
}

fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let home = std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Local"));
        local.join("ordonnanz").join("state")
    }
    #[cfg(not(windows))]
    {
        let state = std::env::var_os("XDG_STATE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        state.join("ordonnanz")
    }
}

fn profile_files(directory: &Path) -> Result<Vec<(String, PathBuf)>, DaemonError> {
    if !directory.exists() {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(directory).map_err(|error| {
        DaemonError::new(
            "EIO",
            format!(
                "cannot read profiles directory {}: {error}",
                directory.display()
            ),
            None,
            1,
        )
    })?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            DaemonError::new("EIO", format!("profiles directory entry: {error}"), None, 1)
        })?;
        let path = entry.path();
        let is_profile = path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "ordn" | "json"));
        if !is_profile || !path.is_file() {
            continue;
        }
        let name = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        files.push((name, path));
    }
    files.sort();
    Ok(files)
}

fn describe_diff(old: Option<&serde_json::Value>, new: &serde_json::Value) -> Vec<String> {
    let Some(old) = old else {
        return vec!["initial configuration".to_string()];
    };
    let old_map: BTreeMap<String, &serde_json::Value> = old
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), value))
                .collect()
        })
        .unwrap_or_default();
    let new_map: BTreeMap<String, &serde_json::Value> = new
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), value))
                .collect()
        })
        .unwrap_or_default();
    let keys: BTreeSet<String> = old_map.keys().chain(new_map.keys()).cloned().collect();
    let mut diff = Vec::new();
    for key in keys {
        match (old_map.get(&key), new_map.get(&key)) {
            (None, Some(_)) => diff.push(format!("{key}: added")),
            (Some(_), None) => diff.push(format!("{key}: removed")),
            (Some(before), Some(after)) if before != after => diff.push(format!("{key}: changed")),
            _ => {}
        }
    }
    if diff.is_empty() {
        diff.push("unchanged".to_string());
    }
    diff
}

fn diagnostic_views(diagnostics: &[ordonnanz_config::Diagnostic]) -> Vec<DiagnosticView> {
    diagnostics
        .iter()
        .map(|diagnostic| DiagnosticView {
            code: diagnostic.code.as_str().to_string(),
            severity: match diagnostic.severity {
                Severity::Error => "error".to_string(),
                Severity::Warning => "warning".to_string(),
                _ => "info".to_string(),
            },
            pointer: diagnostic.pointer.clone(),
            message: diagnostic.message.clone(),
            detail: diagnostic.detail.clone(),
        })
        .collect()
}

fn loss_views(losses: &[Loss]) -> Vec<LossView> {
    losses
        .iter()
        .map(|loss| LossView {
            severity: match loss.severity {
                LossSeverity::Lossy => "lossy",
                LossSeverity::Approximated => "approximated",
                LossSeverity::Ignored => "ignored",
                LossSeverity::Rejected => "rejected",
            }
            .to_string(),
            pointer: loss.pointer.clone(),
            reason: loss.reason.clone(),
        })
        .collect()
}

pub(crate) fn sanitize_profile_name(raw: &str) -> String {
    let mut safe = String::new();
    for character in raw.trim().chars().take(64) {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
            safe.push(character);
        } else {
            safe.push('_');
        }
    }
    let trimmed = safe.trim_matches('_');
    if trimmed.is_empty() {
        "profile".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_group_name(raw: &str) -> Result<String, DaemonError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(DaemonError::invalid(
            "group name must be 1 to 64 characters without control characters",
        ));
    }
    Ok(name.to_string())
}

fn selected_config_tag(config: &RootConfig) -> Option<String> {
    if let Some(tag) = config.route.final_outbound.as_deref() {
        if let Some(outbound) = config.outbounds.iter().find(|outbound| outbound.tag == tag) {
            if outbound.tag != ordonnanz_config::DIRECT_OUTBOUND
                && outbound.tag != ordonnanz_config::REJECT_OUTBOUND
            {
                return Some(outbound.tag.clone());
            }
        }
    }
    config
        .outbounds
        .iter()
        .find(|outbound| {
            outbound.tag != ordonnanz_config::DIRECT_OUTBOUND
                && outbound.tag != ordonnanz_config::REJECT_OUTBOUND
        })
        .or_else(|| config.outbounds.first())
        .map(|outbound| outbound.tag.clone())
}

fn local_profile_group<'a>(state: &'a ControlState, name: &str) -> &'a str {
    if let Some(group) = state.local_profile_groups.get(name) {
        return group;
    }
    state
        .profiles
        .get(name)
        .map_or("local", |profile| profile.group.as_str())
}

fn profile_groups_response(
    state: &ControlState,
    files: &[(String, PathBuf)],
) -> ProfileGroupsResponse {
    let mut groups: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    for name in &state.profile_groups {
        groups.entry(name.clone()).or_insert((0, false));
    }
    for (name, _) in files {
        let entry = groups
            .entry(local_profile_group(state, name).to_string())
            .or_default();
        entry.0 += 1;
        entry.1 |= state.status.profile.as_ref() == Some(name);
    }
    for group in &state.subscription_groups {
        let entry = groups.entry(group.name.clone()).or_default();
        for profile in &group.profiles {
            entry.0 += 1;
            entry.1 |= state.status.profile.as_ref() == Some(&profile.id);
        }
    }
    ProfileGroupsResponse {
        groups: groups
            .into_iter()
            .map(|(name, (count, active))| ProfileGroupView {
                subscription_managed: is_subscription_group(state, &name),
                name,
                count,
                active,
            })
            .collect(),
    }
}

fn is_subscription_group(state: &ControlState, name: &str) -> bool {
    state
        .subscription_groups
        .iter()
        .any(|group| group.name == name)
}

fn require_local_group(state: &ControlState, group: &str) -> Result<(), DaemonError> {
    if is_subscription_group(state, group) {
        return Err(DaemonError::invalid(
            "subscription groups are updated through their subscription link",
        ));
    }
    Ok(())
}

fn owning_subscription_group<'a>(
    state: &'a ControlState,
    profile_id: &str,
) -> Option<&'a SubscriptionGroup> {
    state.subscription_groups.iter().find(|group| {
        group
            .profiles
            .iter()
            .any(|profile| profile.id == profile_id)
    })
}

fn subscription_profile_path_for_state(
    state: &ControlState,
    state_dir: &Path,
    profile_id: &str,
) -> Option<PathBuf> {
    let group = owning_subscription_group(state, profile_id)?;
    let profile = state.profiles.get(profile_id).or_else(|| {
        group
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
    })?;
    profile_config(profile)?;
    Some(subscription_profile_path(
        state_dir,
        &group.name,
        profile_id,
    ))
}

fn subscription_profile_view(
    state_dir: &Path,
    subscription_name: &str,
    profile: &Profile,
    active: bool,
) -> ProfileView {
    let path = subscription_profile_path(state_dir, subscription_name, &profile.id);
    if profile_config(profile).is_none() {
        return ProfileView {
            name: profile.id.clone(),
            path: path.display().to_string(),
            group: subscription_name.to_string(),
            active,
            valid: false,
            outbound: None,
            error: Some(
                "profile has no runnable configuration; only share-link subscription profiles can connect"
                    .to_string(),
            ),
        };
    }
    match load_profile(&path, None) {
        Ok(loaded) => ProfileView {
            name: profile.id.clone(),
            path: path.display().to_string(),
            group: subscription_name.to_string(),
            active,
            valid: true,
            outbound: Some(loaded.route_target().to_string()),
            error: None,
        },
        Err(error) => ProfileView {
            name: profile.id.clone(),
            path: path.display().to_string(),
            group: subscription_name.to_string(),
            active,
            valid: false,
            outbound: None,
            error: Some(redact(&format!("{error:#}"))),
        },
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn subscription_url_hash(url: &str) -> String {
    format!(
        "sha256:{}",
        hex_encode(&crypto_hash(HashAlgorithm::Sha256, url.as_bytes()))
    )
}

fn validate_subscription_name(raw: &str) -> Result<String, DaemonError> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
        || name.contains('/')
        || name.contains('\\')
    {
        return Err(DaemonError::invalid(
            "subscription name must be 1 to 64 characters without slashes or control characters",
        ));
    }
    Ok(name.to_string())
}

fn validate_subscription_url(raw: &str) -> Result<String, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(DaemonError::invalid(
            "subscription URL is empty or too long",
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| DaemonError::invalid("subscription URL is not a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DaemonError::invalid(
            "subscription URL scheme must be http or https",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(DaemonError::invalid("subscription URL has no host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DaemonError::invalid(
            "subscription URL must not embed credentials",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_subscription_interval(secs: u64) -> Result<u64, DaemonError> {
    if !(MIN_SUBSCRIPTION_INTERVAL..=MAX_SUBSCRIPTION_INTERVAL).contains(&secs) {
        return Err(DaemonError::invalid(format!(
            "interval_secs must be between {MIN_SUBSCRIPTION_INTERVAL} and {MAX_SUBSCRIPTION_INTERVAL}"
        )));
    }
    Ok(secs)
}

fn validate_subscription_filters(
    filters: SubscriptionFilters,
) -> Result<SubscriptionFilters, DaemonError> {
    let validate_list = |values: Vec<String>, label: &str, allow_star: bool| {
        if values.len() > 64 {
            return Err(DaemonError::invalid(format!(
                "filters.{label} may contain at most 64 entries"
            )));
        }
        let mut out = Vec::with_capacity(values.len());
        for value in values {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > 128
                || trimmed.chars().any(char::is_control)
                || (!allow_star && trimmed.contains('*'))
            {
                return Err(DaemonError::invalid(format!(
                    "filters.{label} contains an invalid entry"
                )));
            }
            out.push(trimmed.to_ascii_lowercase());
        }
        Ok(out)
    };
    let include = validate_list(filters.include, "include", true)?;
    let exclude = validate_list(filters.exclude, "exclude", true)?;
    if filters.protocols.len() > 32 {
        return Err(DaemonError::invalid(
            "filters.protocols may contain at most 32 entries",
        ));
    }
    let mut protocols = Vec::with_capacity(filters.protocols.len());
    for value in filters.protocols {
        let normalized = value.trim().to_ascii_lowercase();
        if normalized.is_empty()
            || normalized.len() > 32
            || !normalized
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(DaemonError::invalid(
                "filters.protocols contains an invalid protocol name",
            ));
        }
        protocols.push(normalized);
    }
    Ok(SubscriptionFilters {
        include,
        exclude,
        protocols,
    })
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }
    let mut rest = value;
    for part in parts {
        let Some(index) = rest.find(part) else {
            return false;
        };
        rest = &rest[index + part.len()..];
    }
    true
}

fn profile_matches_pattern(pattern: &str, profile: &Profile) -> bool {
    let id = profile.id.to_ascii_lowercase();
    let kind = profile.kind.to_ascii_lowercase();
    let server = profile.outbound.server.to_ascii_lowercase();
    wildcard_match(pattern, &id)
        || wildcard_match(pattern, &kind)
        || wildcard_match(pattern, &server)
}

fn filter_subscription_profiles(
    profiles: Vec<Profile>,
    filters: &SubscriptionFilters,
) -> Vec<Profile> {
    profiles
        .into_iter()
        .filter(|profile| {
            if !filters.protocols.is_empty() {
                let kind = profile.kind.to_ascii_lowercase();
                if !filters.protocols.iter().any(|allowed| allowed == &kind) {
                    return false;
                }
            }
            if !filters.include.is_empty()
                && !filters
                    .include
                    .iter()
                    .any(|pattern| profile_matches_pattern(pattern, profile))
            {
                return false;
            }
            if filters
                .exclude
                .iter()
                .any(|pattern| profile_matches_pattern(pattern, profile))
            {
                return false;
            }
            true
        })
        .collect()
}

fn filters_empty(filters: &SubscriptionFilters) -> bool {
    filters.include.is_empty() && filters.exclude.is_empty() && filters.protocols.is_empty()
}

struct SingleReplyProvider {
    reply: ProviderReply,
}

impl Provider for SingleReplyProvider {
    fn fetch(
        &self,
        _url_hash: &str,
        _etag: Option<&str>,
    ) -> Result<ProviderReply, SubscriptionError> {
        Ok(self.reply.clone())
    }
}

pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            let octets = address.octets();
            if address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_broadcast()
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_documentation()
            {
                return false;
            }
            // Carrier-grade NAT (100.64.0.0/10), IETF protocol assignments and benchmarking.
            if octets[0] == 100 && (64..128).contains(&octets[1]) {
                return false;
            }
            if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
                return false;
            }
            if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                return false;
            }
            if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
                return false;
            }
            if octets[0] >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_multicast())
        }
    }
}

async fn wait_for_cancel(flag: Arc<AtomicBool>) {
    loop {
        if flag.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

enum FetchOutcome {
    NotModified,
    Updated { etag: Option<String>, body: String },
    Cancelled,
}

async fn fetch_subscription_feed(
    url: &str,
    etag: Option<&str>,
    policy: crate::http_security::FetchPolicy,
    cancel: Arc<AtomicBool>,
    timeout: Duration,
) -> Result<FetchOutcome, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid subscription URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("subscription URL scheme must be http or https".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "subscription URL has no host".to_string())?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "subscription URL has no port".to_string())?;
    let mut addresses = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        addresses.push(std::net::SocketAddr::new(ip, port));
    } else {
        let resolved = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|_| "cannot resolve subscription host".to_string())?;
        addresses.extend(resolved);
    }
    if addresses.is_empty() {
        return Err("subscription host has no addresses".to_string());
    }
    if !policy.allow_private && addresses.iter().any(|address| !is_public_ip(address.ip())) {
        return Err(
            "subscription destination resolves to a private or local address; set allow_private to allow it"
                .to_string(),
        );
    }
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("ordonnanz-subscription/0.1");
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&host, &addresses);
    }
    let is_https = parsed.scheme() == "https";
    let (builder, tls) =
        crate::http_security::configure_fetch_client(builder, policy.require_hybrid && is_https)
            .await?;
    let client = builder
        .build()
        .map_err(|_| "cannot create subscription HTTP client".to_string())?;
    let mut request = client
        .get(parsed)
        .header("Accept", "application/json, text/plain;q=0.9, */*;q=0.1");
    if let Some(etag) = etag {
        request = request.header("If-None-Match", etag);
    }
    let mut response = tokio::select! {
        result = request.send() => result.map_err(|error| {
            let detail = redact(&error.without_url().to_string());
            if policy.require_hybrid && is_https {
                format!("subscription request failed with hybrid key exchange required: {detail}")
            } else {
                format!("subscription request failed: {detail}")
            }
        })?,
        _ = wait_for_cancel(cancel.clone()) => return Ok(FetchOutcome::Cancelled),
    };
    if is_https {
        tls.report("subscription");
    }
    if response.status().as_u16() == 304 {
        return Ok(FetchOutcome::NotModified);
    }
    if !response.status().is_success() {
        return Err(format!(
            "subscription server answered HTTP {}",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_SUBSCRIPTION_BYTES as u64)
    {
        return Err("subscription response is too large".to_string());
    }
    let response_etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let deadline = Instant::now() + timeout;
    let mut body = Vec::new();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(FetchOutcome::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("subscription update timed out".to_string());
        }
        let chunk = tokio::select! {
            result = tokio::time::timeout(remaining, response.chunk()) => {
                result
                    .map_err(|_| "subscription update timed out".to_string())?
                    .map_err(|error| {
                        format!("subscription body failed: {}", redact(&error.without_url().to_string()))
                    })?
            }
            _ = wait_for_cancel(cancel.clone()) => return Ok(FetchOutcome::Cancelled),
        };
        match chunk {
            Some(bytes) => {
                if body.len() + bytes.len() > MAX_SUBSCRIPTION_BYTES {
                    return Err("subscription response is too large".to_string());
                }
                body.extend_from_slice(&bytes);
            }
            None => break,
        }
    }
    let body = String::from_utf8(body).map_err(|_| "subscription body is not UTF-8".to_string())?;
    Ok(FetchOutcome::Updated {
        etag: response_etag,
        body,
    })
}

fn subscription_view(
    group: &SubscriptionGroup,
    meta: Option<&SubscriptionMeta>,
) -> SubscriptionView {
    let profile_ids: Vec<String> = group
        .profiles
        .iter()
        .map(|profile| profile.id.clone())
        .collect();
    match meta {
        Some(meta) => SubscriptionView {
            name: group.name.clone(),
            url_hash: group.url_hash.clone(),
            interval_secs: meta.interval_secs,
            enabled: meta.enabled,
            allow_private: meta.allow_private,
            filters: meta.filters.clone(),
            status: meta.status.clone(),
            last_checked_at: meta.last_checked_at,
            last_revision: meta.last_revision,
            profile_count: profile_ids.len(),
            profile_ids,
            last_error: meta.last_error.clone(),
        },
        None => SubscriptionView {
            name: group.name.clone(),
            url_hash: group.url_hash.clone(),
            interval_secs: DEFAULT_SUBSCRIPTION_INTERVAL,
            enabled: false,
            allow_private: false,
            filters: SubscriptionFilters::default(),
            status: "never_updated".to_string(),
            last_checked_at: None,
            last_revision: 0,
            profile_count: profile_ids.len(),
            profile_ids,
            last_error: None,
        },
    }
}

fn subscription_list(state: &ControlState) -> SubscriptionListResponse {
    let mut groups: Vec<&SubscriptionGroup> = state.subscription_groups.iter().collect();
    groups.sort_by(|left, right| left.name.cmp(&right.name));
    SubscriptionListResponse {
        subscriptions: groups
            .into_iter()
            .map(|group| {
                let meta = state
                    .subscriptions
                    .iter()
                    .find(|meta| meta.name == group.name);
                subscription_view(group, meta)
            })
            .collect(),
    }
}

fn sync_subscription_profiles(
    state: &mut ControlState,
    state_dir: &Path,
    group_name: &str,
    profiles: &[Profile],
    removed: &[String],
) {
    for profile in profiles {
        let mut profile = profile.clone();
        profile.group = group_name.to_string();
        if let Some(config) = profile_config(&profile) {
            if let Err(error) =
                materialize_profile_config(state_dir, group_name, &profile.id, config)
            {
                push_log(
                    state,
                    "warn",
                    format!(
                        "subscription `{group_name}` profile `{}` config write failed: {}",
                        profile.id,
                        redact(&error)
                    ),
                );
            }
        } else {
            remove_profile_config(state_dir, group_name, &profile.id);
        }
        let _ = state.profiles.upsert(profile);
    }
    for id in removed {
        let owned = state
            .profiles
            .get(id)
            .is_some_and(|profile| matches!(profile.origin, ProfileOrigin::Subscription { .. }));
        if owned {
            let _ = state.profiles.remove(id);
        }
        remove_profile_config(state_dir, group_name, id);
    }
}

fn settings_choice(field: &str, value: &str, allowed: &[&str]) -> Result<(), DaemonError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(DaemonError::invalid(format!(
            "settings.{field} must be one of {}",
            allowed.join(", ")
        )))
    }
}

fn tun_config(settings: &SettingsDocument) -> ordonnanz_client_core::netstack::NetstackConfig {
    let connection = &settings.connection;
    ordonnanz_client_core::netstack::NetstackConfig {
        mtu: usize::from(connection.mtu),
        tcp_buffer: usize::from(connection.tun_tcp_buffer_kib) * 1024,
        tcp_queue_chunks: usize::from(connection.tun_tcp_queue_chunks),
        poll_interval_ms: u64::from(connection.tun_poll_interval_ms),
        adaptive_jitter: connection.tun_adaptive_jitter,
        stream_buffer_mib: usize::from(connection.tun_stream_buffer_mib),
        priority: connection.tun_priority,
        ..Default::default()
    }
}

fn validate_tun_resources(settings: &SettingsDocument) -> Result<(), DaemonError> {
    let connection = &settings.connection;
    if !matches!(connection.macos_tun_dns_timeout_secs, 3 | 5 | 10 | 15) {
        return Err(DaemonError::invalid(
            "settings.connection.macos_tun_dns_timeout_secs must be 3, 5, 10 or 15",
        ));
    }
    if !matches!(connection.tun_tcp_buffer_kib, 16 | 32 | 64) {
        return Err(DaemonError::invalid(
            "settings.connection.tun_tcp_buffer_kib must be 16, 32 or 64",
        ));
    }
    if !matches!(connection.tun_tcp_queue_chunks, 4 | 8 | 16 | 32) {
        return Err(DaemonError::invalid(
            "settings.connection.tun_tcp_queue_chunks must be 4, 8, 16 or 32",
        ));
    }
    if !connection.tun_priority.is_valid() {
        return Err(DaemonError::invalid(
            "settings.connection.tun_priority.normal_interval must be 1, 2 or 4",
        ));
    }
    if !matches!(connection.tun_stream_buffer_mib, 0 | 1 | 4 | 8 | 16) {
        return Err(DaemonError::invalid(
            "settings.connection.tun_stream_buffer_mib must be 0, 1, 4, 8 or 16",
        ));
    }
    if !matches!(connection.tun_poll_interval_ms, 5 | 10 | 20) {
        return Err(DaemonError::invalid(
            "settings.connection.tun_poll_interval_ms must be 5, 10 or 20",
        ));
    }
    Ok(())
}

fn validate_settings(settings: &SettingsDocument) -> Result<(), DaemonError> {
    let columns = &settings.appearance.profile_columns;
    let unique: BTreeSet<_> = columns.iter().map(String::as_str).collect();
    if !columns.is_empty()
        && (unique.len() != columns.len()
            || !unique.contains("profile")
            || !unique.contains("group")
            || !unique.iter().all(|id| {
                matches!(
                    *id,
                    "profile" | "group" | "status" | "traffic" | "outbound" | "test" | "actions"
                )
            }))
    {
        return Err(DaemonError::invalid(
            "profile table columns must be unique and include profile and group",
        ));
    }
    if settings.schema_version != 1 {
        return Err(DaemonError::invalid(format!(
            "settings.schema_version {} is not supported (expected 1)",
            settings.schema_version
        )));
    }
    let appearance = &settings.appearance;
    settings_choice(
        "appearance.theme_pack",
        &appearance.theme_pack,
        &["system", "daylight", "midnight", "frost", "high-contrast"],
    )?;
    settings_choice(
        "appearance.appearance",
        &appearance.appearance,
        &["light", "dark", "system"],
    )?;
    settings_choice(
        "appearance.accent",
        &appearance.accent,
        &["gold", "blue", "teal"],
    )?;
    settings_choice(
        "appearance.density",
        &appearance.density,
        &["comfortable", "compact"],
    )?;
    settings_choice(
        "appearance.motion",
        &appearance.motion,
        &["full", "reduced"],
    )?;
    if !(10..=24).contains(&appearance.font_size) {
        return Err(DaemonError::invalid(
            "settings.appearance.font_size must be between 10 and 24",
        ));
    }
    settings_choice(
        "appearance.font_family",
        &appearance.font_family,
        &["system", "sans", "serif", "mono"],
    )?;
    settings_choice("locale.language", &settings.locale.language, &["en"])?;
    settings_choice(
        "locale.direction",
        &settings.locale.direction,
        &["auto", "ltr", "rtl"],
    )?;
    if settings.window.tray_actions.len() > 8 {
        return Err(DaemonError::invalid(
            "settings.window.tray_actions may contain at most 8 actions",
        ));
    }
    let mut seen_actions = BTreeSet::new();
    for action in &settings.window.tray_actions {
        settings_choice(
            "window.tray_actions",
            action,
            &["toggle_connection", "show", "profiles", "settings", "quit"],
        )?;
        if !seen_actions.insert(action) {
            return Err(DaemonError::invalid(
                "settings.window.tray_actions must not contain duplicates",
            ));
        }
    }
    settings_choice(
        "connection.mode",
        &settings.connection.mode,
        ordonnanz_control::daemon::CONNECTION_MODES,
    )?;
    if !(1024..=65535).contains(&settings.connection.proxy_port) {
        return Err(DaemonError::invalid(
            "settings.connection.proxy_port must be between 1024 and 65535",
        ));
    }
    if !(576..=9000).contains(&settings.connection.mtu) {
        return Err(DaemonError::invalid(
            "settings.connection.mtu must be between 576 and 9000",
        ));
    }
    validate_tun_resources(settings)?;
    if !(1..=4096).contains(&settings.connection.max_connections) {
        return Err(DaemonError::invalid(
            "settings.connection.max_connections must be between 1 and 4096",
        ));
    }
    settings_choice(
        "connection.ipv6_policy",
        &settings.connection.ipv6_policy,
        &["tunnel", "direct", "block"],
    )?;
    if settings.connection.windows_bypass_prefixes.len() > 128 {
        return Err(DaemonError::invalid(
            "settings.connection.windows_bypass_prefixes may contain at most 128 prefixes",
        ));
    }
    let mut bypass_prefixes = BTreeSet::new();
    for prefix in &settings.connection.windows_bypass_prefixes {
        let Some((address, length)) = prefix.split_once('/') else {
            return Err(DaemonError::invalid(
                "settings.connection.windows_bypass_prefixes entries must be CIDR prefixes",
            ));
        };
        let address: std::net::IpAddr = address.parse().map_err(|_| {
            DaemonError::invalid(
                "settings.connection.windows_bypass_prefixes contains an invalid address",
            )
        })?;
        let length: u8 = length.parse().map_err(|_| {
            DaemonError::invalid(
                "settings.connection.windows_bypass_prefixes contains an invalid prefix length",
            )
        })?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if length == 0 || length > max {
            return Err(DaemonError::invalid(
                "settings.connection.windows_bypass_prefixes prefix length is out of range",
            ));
        }
        if !bypass_prefixes.insert(prefix.clone()) {
            return Err(DaemonError::invalid(
                "settings.connection.windows_bypass_prefixes must not contain duplicates",
            ));
        }
    }
    let testing = &settings.testing;
    if testing.url.is_empty() || testing.url.len() > 512 {
        return Err(DaemonError::invalid(
            "settings.testing.url must be 1 to 512 characters",
        ));
    }
    let parsed = reqwest::Url::parse(&testing.url)
        .map_err(|_| DaemonError::invalid("settings.testing.url must be a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(DaemonError::invalid(
            "settings.testing.url must be an http or https URL with a host",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DaemonError::invalid(
            "settings.testing.url must not embed credentials",
        ));
    }
    if !(1..=120).contains(&testing.timeout_secs) {
        return Err(DaemonError::invalid(
            "settings.testing.timeout_secs must be between 1 and 120",
        ));
    }
    if !(1..=32).contains(&testing.concurrency) {
        return Err(DaemonError::invalid(
            "settings.testing.concurrency must be between 1 and 32",
        ));
    }
    if testing.service_checks.len() > 16 {
        return Err(DaemonError::invalid(
            "settings.testing.service_checks may contain at most 16 checks",
        ));
    }
    let mut seen_checks = BTreeSet::new();
    for check in &testing.service_checks {
        settings_choice(
            "testing.service_checks",
            check,
            &["dns", "stun", "canary", "latency", "exit_ip", "services"],
        )?;
        if !seen_checks.insert(check) {
            return Err(DaemonError::invalid(
                "settings.testing.service_checks must not contain duplicates",
            ));
        }
    }
    let subscriptions = &settings.subscriptions;
    validate_subscription_interval(subscriptions.interval_secs)?;
    if subscriptions.hwid.len() > 256 || subscriptions.hwid.chars().any(char::is_control) {
        return Err(DaemonError::invalid(
            "settings.subscriptions.hwid must be at most 256 characters without control characters",
        ));
    }
    if subscriptions.custom_params.len() > 32 {
        return Err(DaemonError::invalid(
            "settings.subscriptions.custom_params may contain at most 32 entries",
        ));
    }
    for (key, value) in &subscriptions.custom_params {
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(DaemonError::invalid(
                "settings.subscriptions.custom_params keys must be 1 to 64 ASCII identifier characters",
            ));
        }
        if value.len() > 1024 || value.chars().any(char::is_control) {
            return Err(DaemonError::invalid(
                "settings.subscriptions.custom_params values must be at most 1024 characters without control characters",
            ));
        }
    }
    settings_choice(
        "logging.level",
        &settings.logging.level,
        &["trace", "debug", "info", "warn", "error"],
    )?;
    if settings.logging.hide_lines.len() > 512
        || settings.logging.hide_lines.chars().any(char::is_control)
    {
        return Err(DaemonError::invalid(
            "settings.logging.hide_lines must be at most 512 characters without control characters",
        ));
    }
    if !(100..=100_000).contains(&settings.logging.max_lines) {
        return Err(DaemonError::invalid(
            "settings.logging.max_lines must be between 100 and 100000",
        ));
    }
    let integrations = &settings.integrations;
    if !(1024..=65535).contains(&integrations.api_port) {
        return Err(DaemonError::invalid(
            "settings.integrations.api_port must be between 1024 and 65535",
        ));
    }
    if !integrations.api_path.starts_with('/')
        || integrations.api_path.len() > 128
        || integrations.api_path.chars().any(char::is_control)
    {
        return Err(DaemonError::invalid(
            "settings.integrations.api_path must start with / and be at most 128 characters",
        ));
    }
    if integrations.remote_bind {
        return Err(DaemonError::invalid(
            "settings.integrations.remote_bind is not supported; the control API is local-only",
        ));
    }
    settings_choice(
        "updates.channel",
        &settings.updates.channel,
        &["stable", "beta"],
    )?;
    let surfaces = &settings.native_surfaces;
    if surfaces.target_profile.len() > 128
        || surfaces.target_profile.chars().any(char::is_control)
        || (surfaces.target_profile.trim().is_empty() && !surfaces.target_profile.is_empty())
    {
        return Err(DaemonError::invalid(
            "settings.native_surfaces.target_profile must be empty or at most 128 characters without control characters",
        ));
    }
    if !(5..=60).contains(&surfaces.refresh_minutes) {
        return Err(DaemonError::invalid(
            "settings.native_surfaces.refresh_minutes must be between 5 and 60",
        ));
    }
    if !matches!(
        surfaces.widget_icon.as_str(),
        "app" | "shield" | "lock" | "globe" | "network" | "bolt" | "moon" | "custom"
    ) {
        return Err(DaemonError::invalid(
            "settings.native_surfaces.widget_icon must be app, shield, lock, globe, network, bolt, moon or custom",
        ));
    }
    let shortcuts = &settings.shortcuts;
    if shortcuts.bindings.len() > 128 {
        return Err(DaemonError::invalid(
            "settings.shortcuts.bindings may contain at most 128 actions",
        ));
    }
    let mut effective = ordonnanz_control::daemon::default_shortcut_bindings();
    for (action, chord) in &shortcuts.bindings {
        if action.is_empty()
            || action.len() > 64
            || !action.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'_')
            })
        {
            return Err(DaemonError::invalid(
                "settings.shortcuts.bindings action ids must be 1 to 64 lowercase ASCII letters, digits, dots, dashes or underscores",
            ));
        }
        if !ordonnanz_control::daemon::is_valid_shortcut_chord(chord) {
            return Err(DaemonError::invalid(format!(
                "settings.shortcuts.bindings.{action} must be empty or modifiers ctrl, alt, shift, meta in that order followed by a key (for example ctrl+shift+c)"
            )));
        }
        effective.insert(action.clone(), chord.clone());
    }
    let mut seen_chords: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (action, chord) in &effective {
        if chord.is_empty() {
            continue;
        }
        let context = shortcut_context(action).to_string();
        let seen = seen_chords.entry(context).or_default();
        if let Some(previous) = seen.insert(chord.clone(), action.clone()) {
            let reported = if shortcuts.bindings.contains_key(action) {
                action.as_str()
            } else {
                previous.as_str()
            };
            let other = if reported == action.as_str() {
                previous.as_str()
            } else {
                action.as_str()
            };
            return Err(DaemonError::invalid(format!(
                "settings.shortcuts.bindings.{reported} duplicates the shortcut chord already assigned to {other}"
            )));
        }
    }
    Ok(())
}

/// Shortcut runtime context: desktop globals, terminal dashboard, or one page screen.
fn shortcut_context(action: &str) -> &str {
    if let Some(rest) = action.strip_prefix("page.") {
        rest.split('.').next().unwrap_or("page")
    } else if action.starts_with("desktop.") {
        "desktop"
    } else if action.starts_with("tui.") {
        "terminal"
    } else {
        "other"
    }
}

/// Honest capability for Linux app-managed profiles (ADR-0023).
///
/// Linux profiles are ordonnanz profiles activated through the helper/TUN path; no
/// NetworkManager VPN plugin is shipped. The flag is true only on Linux when the helper
/// path is configured in this daemon session and at least one profile exists, and otherwise
/// carries an actionable, secret-free explanation.
fn linux_profile_capability(profile_count: usize, helper_configured: bool) -> CapabilityView {
    if !cfg!(target_os = "linux") {
        return CapabilityView {
            key: "connection.linux_profile".to_string(),
            supported: false,
            detail: "Linux app-managed profiles are only available on Linux; macOS native profiles use connection.native_vpn".to_string(),
        };
    }
    if !helper_configured {
        return CapabilityView {
            key: "connection.linux_profile".to_string(),
            supported: false,
            detail: "Linux helper/TUN is not configured in this daemon session; start ordonnanzd with the installed helper socket/service. Profiles are app-managed by ordonnanz and do not appear in NetworkManager VPN menus".to_string(),
        };
    }
    if profile_count == 0 {
        return CapabilityView {
            key: "connection.linux_profile".to_string(),
            supported: false,
            detail: "No ordonnanz profiles are configured yet; add or import a profile. Linux profiles are app-managed by ordonnanz and do not appear in NetworkManager VPN menus".to_string(),
        };
    }
    CapabilityView {
        key: "connection.linux_profile".to_string(),
        supported: true,
        detail: format!(
            "{profile_count} app-managed Linux profile(s) ready; profiles are managed by ordonnanz and do not appear in GNOME/KDE NetworkManager VPN menus (no NetworkManager plugin is installed)"
        ),
    }
}

#[cfg(target_os = "macos")]
fn system_proxy_capability() -> CapabilityView {
    CapabilityView {
        key: "connection.system_proxy".to_string(),
        supported: true,
        detail: "macOS system proxy via networksetup (HTTP, HTTPS and SOCKS) on the active default-route service with snapshot restore".to_string(),
    }
}

#[cfg(target_os = "linux")]
fn system_proxy_capability() -> CapabilityView {
    use ordonnanz_platform::linux_resolver::SystemResolverRunner;
    use ordonnanz_platform::linux_system_proxy::ProxyBackend;

    let session = linux_desktop_session();
    match session.detect_backend(&SystemResolverRunner) {
        Ok(ProxyBackend::Gnome) => CapabilityView {
            key: "connection.system_proxy".to_string(),
            supported: true,
            detail: "Linux GNOME system proxy via gsettings (HTTP, HTTPS and SOCKS) with snapshot restore".to_string(),
        },
        Ok(ProxyBackend::Kde) => CapabilityView {
            key: "connection.system_proxy".to_string(),
            supported: true,
            detail: "Linux KDE Plasma system proxy via kioslaverc (HTTP, HTTPS and SOCKS) with snapshot restore".to_string(),
        },
        Err(error) => CapabilityView {
            key: "connection.system_proxy".to_string(),
            supported: false,
            detail: error.to_string(),
        },
    }
}

#[cfg(target_os = "windows")]
fn system_proxy_capability() -> CapabilityView {
    match ordonnanz_platform::windows_system_proxy::check_current_user_support() {
        Ok(()) => CapabilityView {
            key: "connection.system_proxy".to_string(),
            supported: true,
            detail: "Windows per-user system proxy via WinINET (HTTP, HTTPS and SOCKS) with registry snapshot/restore, readback verification and PAC/auto-detect preservation; WinHTTP-only apps that ignore WinINET are not redirected".to_string(),
        },
        Err(error) => CapabilityView {
            key: "connection.system_proxy".to_string(),
            supported: false,
            detail: format!(
                "Windows system proxy is unavailable: {error}. Use local-proxy mode or configure proxy settings manually; machine-wide proxy policy is never overwritten."
            ),
        },
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn system_proxy_capability() -> CapabilityView {
    CapabilityView {
        key: "connection.system_proxy".to_string(),
        supported: false,
        detail: "system-proxy OS integration is available on macOS, Windows and Linux GNOME/KDE; other platforms remain unimplemented".to_string(),
    }
}

#[cfg(target_os = "linux")]
fn linux_tools_status() -> (bool, String) {
    const IP_CANDIDATES: &[&str] = &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"];
    const NFT_CANDIDATES: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];
    let ip = IP_CANDIDATES.iter().any(|path| Path::new(path).is_file());
    let nft = NFT_CANDIDATES.iter().any(|path| Path::new(path).is_file());
    let mut missing = Vec::new();
    if !ip {
        missing.push("ip (iproute2)");
    }
    if !nft {
        missing.push("nft (nftables)");
    }
    if missing.is_empty() {
        (true, "ip and nft are available".to_string())
    } else {
        (false, format!("missing {}", missing.join(" and ")))
    }
}

#[cfg(target_os = "linux")]
fn linux_init_status() -> (bool, String) {
    if Path::new("/run/systemd/system").is_dir() {
        (
            true,
            "systemd detected: user daemon plus dedicated ordonnanz-helper system service; helper authorization uses polkit when the peer uid differs".to_string(),
        )
    } else if Path::new("/sbin/openrc-run").is_file() || Path::new("/usr/sbin/openrc-run").is_file()
    {
        (
            true,
            "OpenRC detected (Alpine style): dedicated ordonnanz daemon and ordonnanz-helper users; helper uses file capabilities or an explicit documented root fallback, and polkit is optional. Alpine ships CLI/daemon/helper/server/MCP only, not the desktop GUI.".to_string(),
        )
    } else {
        (
            false,
            "No supported init system detected (systemd or OpenRC); start ordonnanzd and ordonnanz-helper manually or use local-proxy mode".to_string(),
        )
    }
}

#[cfg(not(target_os = "linux"))]
fn linux_tools_status() -> (bool, String) {
    (false, "Linux tools are only checked on Linux".to_string())
}

fn app_attribution_detail() -> String {
    if cfg!(target_os = "macos") {
        "Best-effort app attribution reads macOS process and socket tables; unresolved sockets or permission failures stay Unknown app instead of being guessed.".to_string()
    } else if cfg!(target_os = "linux") {
        "Best-effort app attribution reads Linux /proc socket and process tables; hidden processes, permission failures or missing sockets stay Unknown app instead of being guessed.".to_string()
    } else if cfg!(target_os = "windows") {
        "Best-effort app attribution reads Windows IP Helper TCP/UDP owner tables and executable image paths; protected processes, permission failures or missing sockets stay Unknown app instead of being guessed.".to_string()
    } else {
        "App attribution is not available on this platform; flows stay Unknown app with an explicit attribution state.".to_string()
    }
}

#[cfg(target_os = "windows")]
fn windows_helper_capability() -> CapabilityView {
    use ordonnanz_platform::windows_helper::{HelperServiceStatus, query_helper_service_status};
    let status = query_helper_service_status().map_err(|error| redact(&error.to_string()));
    match status {
        Ok(HelperServiceStatus::Running) => CapabilityView {
            key: "connection.windows_helper".to_string(),
            supported: true,
            detail: "Windows helper service is installed and running; the one-time administrator setup is complete and reconnects reuse the service without another UAC prompt. Standard TUN uses the helper-owned Wintun adapter over the owner-ACL helper pipes.".to_string(),
        },
        Ok(HelperServiceStatus::Stopped) => CapabilityView {
            key: "connection.windows_helper".to_string(),
            supported: false,
            detail: "Windows helper service is installed but stopped. Open Permissions and choose Start Windows helper (Windows shows its native administrator prompt), then retry; TUN modes stay disabled until the service is running.".to_string(),
        },
        Ok(HelperServiceStatus::Missing) => CapabilityView {
            key: "connection.windows_helper".to_string(),
            supported: false,
            detail: "Windows helper service is not installed. Open Permissions and choose Install Windows helper once (Windows asks for administrator approval natively); later reconnects and updates reuse the service. Until then TUN modes are unavailable and local-proxy/system-proxy modes stay usable.".to_string(),
        },
        Err(detail) => CapabilityView {
            key: "connection.windows_helper".to_string(),
            supported: false,
            detail: format!(
                "Windows helper service status could not be read: {detail}. No request data or secrets are logged."
            ),
        },
    }
}

fn settings_capabilities(
    ne_ipc_available: bool,
    tun_helper_available: bool,
    profile_count: usize,
) -> Vec<CapabilityView> {
    let mut capabilities = vec![
        CapabilityView {
            key: "security.post_quantum_kex".into(), supported: true,
            detail: "Hybrid key exchange is available on supported TLS, QUIC and native VLESS paths.".into(),
        },
        CapabilityView {
            key: "security.post_quantum_auth".into(), supported: true,
            detail: "ML-DSA-65 server signatures are supported by native pinned TLS and REALITY when configured.".into(),
        },
        CapabilityView {
            key: "security.vless_encryption".into(), supported: true,
            detail: "Native 1-RTT VLESS Encryption is available with one provider public key.".into(),
        },
        CapabilityView {
            key: "security.quic_pq_kex".into(), supported: true,
            detail: "Supported QUIC outbounds can negotiate X25519 with ML-KEM-768.".into(),
        },
        CapabilityView {
            key: "appearance.theme_packs".to_string(),
            supported: true,
            detail: "System, Daylight, Midnight, Frost and High contrast theme choices".to_string(),
        },
        CapabilityView {
            key: "locale.rtl".to_string(),
            supported: true,
            detail: "English interface with mirrored layout direction".to_string(),
        },
        CapabilityView {
            key: "visibility.app_attribution".to_string(),
            supported: ordonnanz_platform::attribution::attribution_supported(),
            detail: app_attribution_detail(),
        },
        CapabilityView {
            key: "window.tray".to_string(),
            supported: true,
            detail: "tray and menu-bar actions are stored for the desktop shell".to_string(),
        },
        CapabilityView {
            key: "connection.tun".to_string(),
            supported: if cfg!(target_os = "linux") {
                let (tools_ok, _) = linux_tools_status();
                tun_helper_available && tools_ok
            } else if cfg!(target_os = "windows") {
                tun_helper_available
            } else {
                cfg!(target_os = "macos") && tun_helper_available
            },
            detail: if cfg!(target_os = "linux") {
                let (tools_ok, tools_detail) = linux_tools_status();
                if !tun_helper_available {
                    "Linux helper socket is not configured in this daemon session; start ordonnanzd with the installed helper service/socket".to_string()
                } else if !tools_ok {
                    format!("Linux helper requires iproute2 and nftables: {tools_detail}")
                } else {
                    "Linux helper and TUN path ready; peer authorization uses SO_PEERCRED plus polkit org.ordonnanz.helper.manage (the first approval is remembered for your user)".to_string()
                }
            } else if cfg!(target_os = "macos") && tun_helper_available {
                "macOS privileged utun helper available; install it once with administrator authorization, then reuse it across connections".to_string()
            } else if cfg!(target_os = "macos") {
                "macOS TUN helper is not configured in this daemon session; use system-proxy mode".to_string()
            } else if cfg!(target_os = "windows") && tun_helper_available {
                "Windows TUN is ready for standard tun and tun+local-proxy modes with the helper-owned Wintun adapter, owner-ACL helper pipe and persistent WFP fail-closed outbound guard; split-route/split/strict DNS and native VPN profile modes remain capability-gated; system proxy is reported separately by connection.system_proxy".to_string()
            } else if cfg!(target_os = "windows") {
                "Windows TUN helper pipe is not configured in this daemon session; start ordonnanzd with --helper-socket pointing at the installed helper pipe and install the helper service once".to_string()
            } else {
                "TUN is available with the Linux helper or the macOS Network Extension provider".to_string()
            },
        },
        CapabilityView {
            key: "connection.optimizer".to_string(),
            supported: if cfg!(target_os = "linux") {
                let (tools_ok, _) = linux_tools_status();
                tun_helper_available && tools_ok
            } else if cfg!(target_os = "windows") {
                tun_helper_available
            } else {
                cfg!(target_os = "macos") && tun_helper_available
            },
            detail: "Optimizer only keeps the TUN helper for packet scheduling and local DNS optimization, sends every flow direct and never dials a VPN profile or server; requires the same helper support as TUN on Windows, Linux and macOS".to_string(),
        },
        CapabilityView {
            key: "connection.kill_switch".to_string(),
            supported: cfg!(any(target_os = "linux", target_os = "macos", target_os = "windows")) && tun_helper_available,
            detail: "Blocks direct internet when helper-based TUN is disconnected or unavailable.".into(),
        },
        CapabilityView {
            key: "connection.native_vpn".to_string(),
            supported: cfg!(target_os = "macos") && ne_ipc_available,
            detail: if cfg!(target_os = "macos") && ne_ipc_available {
                "Native macOS VPN profiles use the signed Network Extension system extension; set it up on the Permissions page".to_string()
            } else if cfg!(target_os = "macos") {
                "Start the macOS desktop host so ordonnanzd has the Network Extension IPC configured".to_string()
            } else {
                "Native macOS VPN profiles are only available on macOS; Linux profiles are app-managed (connection.linux_profile) and do not appear in NetworkManager VPN menus".to_string()
            },
        },
        system_proxy_capability(),
        linux_profile_capability(profile_count, tun_helper_available),
        CapabilityView {
            key: "connection.allow_insecure_tls".to_string(),
            supported: true,
            detail: "stored preference; only applies where a profile explicitly allows insecure TLS".to_string(),
        },
        CapabilityView {
            key: "integrations.remote_bind".to_string(),
            supported: false,
            detail: "the control API is local-only; remote binding requires TLS and authentication and is refused".to_string(),
        },
        CapabilityView {
            key: "updates.auto_check".to_string(),
            supported: true,
            detail: "preference stored for the desktop updater".to_string(),
        },
    ];
    #[cfg(target_os = "linux")]
    {
        let (tools_ok, tools_detail) = linux_tools_status();
        let (init_ok, init_detail) = linux_init_status();
        capabilities.push(CapabilityView {
            key: "connection.linux_helper".to_string(),
            supported: tun_helper_available,
            detail: if tun_helper_available {
                "Linux helper socket configured; SO_PEERCRED plus polkit org.ordonnanz.helper.manage authorize peers; the first approval is remembered for that user in /var/lib/ordonnanz-helper/authorized-uids so reconnects and disconnects do not prompt again; no setuid/sudo fallback".to_string()
            } else {
                "Linux helper is not configured in this daemon session; install the distro package and start the helper service, or use system-proxy/local-proxy mode".to_string()
            },
        });
        capabilities.push(CapabilityView {
            key: "connection.linux_tools".to_string(),
            supported: tools_ok,
            detail: format!("Required network tools: {tools_detail}"),
        });
        capabilities.push(CapabilityView {
            key: "connection.linux_init".to_string(),
            supported: init_ok,
            detail: format!("{init_detail}. Auto-start/service control stays with the init system; no GUI autostart toggle is installed"),
        });
        capabilities.push(CapabilityView {
            key: "connection.linux_dns".to_string(),
            supported: tun_helper_available,
            detail: "DNS capture uses the helper's nftables port-53/853 redirect to the tunnel gateway 10.0.0.1, so the unprivileged daemon does not prompt for resolver admin auth; a root-run daemon can also configure systemd-resolved, openresolv/resolvconf or a snapshotted /etc/resolv.conf with readback/restore".to_string(),
        });
    }
    #[cfg(target_os = "windows")]
    {
        capabilities.push(windows_helper_capability());
        capabilities.push(CapabilityView {
            key: "connection.windows_wfp".to_string(),
            supported: tun_helper_available,
            detail: if tun_helper_available {
                "The Windows helper owns a persistent Windows Filtering Platform sublayer with default outbound IPv4/IPv6 blocks, loopback/DHCP/Wintun permits and explicit server/direct permits; Windows Firewall profile defaults are not changed and stale owned filters are reconciled on startup/repair".to_string()
            } else {
                "Windows WFP guard needs the helper service configured in this daemon session; start ordonnanzd with the installed helper pipe".to_string()
            },
        });
        capabilities.push(CapabilityView {
            key: "connection.windows_bypass_prefixes".to_string(),
            supported: tun_helper_available,
            detail: "Optional OS prefix bypass (up to 128 IPv4/IPv6 CIDR prefixes, off by default) routes listed destinations outside the Wintun tunnel; bypassed flows are not captured or shown in the flow ledger and large lists can slow route changes".to_string(),
        });
        capabilities.push(CapabilityView {
            key: "connection.windows_strict_route".to_string(),
            supported: tun_helper_available,
            detail: "Strict route defaults on: WFP blocks non-permitted outbound DNS and DNS-over-TLS (ports 53/853) outside loopback and ordonnanz paths; DNS-over-HTTPS on port 443 is not covered. Turning it off is explicit and may allow DNS leaks".to_string(),
        });
    }
    capabilities.sort_by(|left, right| left.key.cmp(&right.key));
    capabilities
}

fn settings_response(
    settings: &SettingsDocument,
    ne_ipc_available: bool,
    tun_helper_available: bool,
    profile_count: usize,
) -> SettingsResponse {
    SettingsResponse {
        settings: settings.clone(),
        capabilities: settings_capabilities(ne_ipc_available, tun_helper_available, profile_count),
    }
}

fn validate_test_url(raw: &str) -> Result<String, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(DaemonError::invalid("test URL is empty or too long"));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| DaemonError::invalid("test URL is not a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(DaemonError::invalid(
            "test URL must be an http or https URL with a host",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DaemonError::invalid("test URL must not embed credentials"));
    }
    Ok(trimmed.to_string())
}

fn validate_udp_test_url(raw: &str) -> Result<String, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(DaemonError::invalid("test URL is empty or too long"));
    }
    let Some(rest) = trimmed.strip_prefix("udp://") else {
        return Err(DaemonError::invalid(
            "UDP speed test URL must use udp://host:port",
        ));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Err(DaemonError::invalid(
            "UDP speed test URL must use udp://host:port",
        ));
    };
    if host.trim().is_empty() || port.parse::<u16>().ok().filter(|port| *port > 0).is_none() {
        return Err(DaemonError::invalid(
            "UDP speed test URL must use udp://host:port",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_test_request(
    settings: &SettingsDocument,
    request: TestRequest,
) -> Result<TestRequest, DaemonError> {
    let kind = request.kind.trim().to_ascii_lowercase();
    if !matches!(
        kind.as_str(),
        "url"
            | "latency"
            | "gaming_latency"
            | "ping"
            | "exit_ip"
            | "speed"
            | "tcp_download"
            | "tcp_upload"
            | "udp_download"
            | "udp_upload"
            | "dns"
            | "services"
            | "compound"
    ) {
        return Err(DaemonError::invalid(
            "test kind must be url, latency, gaming_latency, ping, exit_ip, speed, tcp_download, tcp_upload, udp_download, udp_upload, dns, services or compound",
        ));
    }
    let timeout_secs = request
        .timeout_secs
        .unwrap_or(settings.testing.timeout_secs);
    if !(1..=120).contains(&timeout_secs) {
        return Err(DaemonError::invalid(
            "test timeout_secs must be between 1 and 120",
        ));
    }
    let url = if matches!(
        kind.as_str(),
        "url" | "latency" | "gaming_latency" | "ping" | "compound"
    ) {
        let raw = request
            .url
            .clone()
            .unwrap_or_else(|| settings.testing.url.clone());
        Some(validate_test_url(&raw)?)
    } else if matches!(kind.as_str(), "udp_download" | "udp_upload") {
        request
            .url
            .as_deref()
            .map(validate_udp_test_url)
            .transpose()?
    } else if kind == "dns"
        && request
            .url
            .as_deref()
            .is_some_and(|url| url.starts_with("udp://"))
    {
        let address = request.url.as_deref().unwrap_or_default();
        let authority = address.trim_start_matches("udp://");
        if authority
            .parse::<std::net::SocketAddr>()
            .ok()
            .is_none_or(|socket| socket.port() == 0)
        {
            return Err(DaemonError::invalid(
                "custom DNS resolver must use udp://IP:port",
            ));
        }
        Some(address.to_string())
    } else {
        request.url.as_deref().map(validate_test_url).transpose()?
    };
    if kind == "gaming_latency"
        && !ordonnanz_gaming::catalog::TITLES.iter().any(|t| {
            !t.service.is_empty()
                && url.as_deref() == Some(format!("https://{}/", t.service).as_str())
        })
    {
        return Err(DaemonError::invalid("Select a supported gaming service"));
    }
    let services = if matches!(kind.as_str(), "services" | "compound") {
        let source = if request.services.is_empty() {
            settings.testing.service_checks.clone()
        } else {
            request
                .services
                .iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .collect()
        };
        if source.len() > 16 {
            return Err(DaemonError::invalid(
                "test services may contain at most 16 checks",
            ));
        }
        for name in &source {
            if !matches!(
                name.as_str(),
                "dns" | "stun" | "canary" | "latency" | "exit_ip" | "services"
            ) {
                return Err(DaemonError::invalid(
                    "test services contains an unsupported check name",
                ));
            }
        }
        source
    } else {
        Vec::new()
    };
    if let Some(profile) = &request.profile {
        if profile.trim().is_empty()
            || !matches!(
                kind.as_str(),
                "url"
                    | "latency"
                    | "ping"
                    | "dns"
                    | "tcp_download"
                    | "tcp_upload"
                    | "udp_download"
                    | "udp_upload"
            )
        {
            return Err(DaemonError::invalid(
                "select a profile and use a supported profile test",
            ));
        }
    }
    if request.network_path.is_some() && request.profile.is_none() {
        return Err(DaemonError::invalid(
            "Select a profile to choose a test network path.",
        ));
    }
    Ok(TestRequest {
        profile: request.profile,
        network_path: request.network_path,
        kind,
        url,
        timeout_secs: Some(timeout_secs),
        services,
    })
}

fn validate_outbound_test_request(
    request: OutboundTestRequest,
) -> Result<(String, u16, Duration), DaemonError> {
    let server = request.server.trim().to_string();
    if server.is_empty() {
        return Err(DaemonError::invalid("server is required"));
    }
    if server.len() > 253
        || server.chars().any(|character| {
            character.is_control() || character.is_whitespace() || character == '/'
        })
    {
        return Err(DaemonError::invalid(
            "server must be a hostname or IP address without a scheme or path",
        ));
    }
    if request.port == 0 {
        return Err(DaemonError::invalid("port must be between 1 and 65535"));
    }
    let timeout_secs = request.timeout_secs.unwrap_or(5);
    if !(1..=10).contains(&timeout_secs) {
        return Err(DaemonError::invalid(
            "outbound test timeout_secs must be between 1 and 10",
        ));
    }
    Ok((server, request.port, Duration::from_secs(timeout_secs)))
}

fn test_job_view(job: &TestJob) -> TestJobView {
    TestJobView {
        id: job.id,
        kind: job.request.kind.clone(),
        status: job.status.clone(),
        created_at: job.created_at,
        started_at: job.started_at,
        finished_at: job.finished_at,
        result: job.result.clone(),
        error: job.error.clone(),
    }
}

fn test_list(state: &ControlState) -> TestListResponse {
    TestListResponse {
        jobs: state.test_jobs.iter().map(test_job_view).collect(),
        concurrency: state.settings.testing.concurrency,
    }
}

#[derive(Debug)]
struct TestOutcome {
    status: &'static str,
    result: Option<TestResultView>,
    error: Option<String>,
}

impl TestOutcome {
    fn pass(result: TestResultView) -> Self {
        Self {
            status: "pass",
            result: Some(result),
            error: None,
        }
    }

    fn fail(result: TestResultView, error: String) -> Self {
        Self {
            status: "fail",
            result: Some(result),
            error: Some(error),
        }
    }

    fn unknown(message: String) -> Self {
        Self {
            status: "unknown",
            result: None,
            error: Some(message),
        }
    }

    fn cancelled() -> Self {
        Self {
            status: "cancelled",
            result: None,
            error: Some("cancelled".to_string()),
        }
    }

    fn detail(&self) -> String {
        self.result
            .as_ref()
            .map(|result| result.detail.clone())
            .or_else(|| self.error.clone())
            .unwrap_or_default()
    }
}

fn profile_dial_detail(error: &OutboundError) -> &'static str {
    match error {
        OutboundError::Tls(TlsError::UnsupportedCertificateKey) => {
            "The profile server presented an unsupported certificate key type. Check the server name and ask the provider which certificate the server presents."
        }
        OutboundError::Tls(TlsError::UnsupportedFingerprint(_)) => {
            "The profile uses an unsupported TLS fingerprint. Choose one supported by this build and your provider."
        }
        OutboundError::Tls(TlsError::HybridKeyExchangeRequired) => {
            "The profile server did not negotiate the required hybrid TLS key exchange."
        }
        OutboundError::Tls(TlsError::Certificate(_)) => {
            "Could not verify the profile server's TLS certificate. Check the server name and configured certificate or authentication settings."
        }
        OutboundError::Tls(TlsError::Reality(_)) | OutboundError::Reality(_) => {
            "Could not authenticate the profile server with REALITY. Check the server name and REALITY settings."
        }
        OutboundError::Tls(_) => {
            "TLS handshake with the profile server failed. Check the server and TLS settings."
        }
        OutboundError::Resolve(..) => {
            "Could not resolve the profile server address. Check the configured hostname and network."
        }
        _ => "Profile dial failed. Check the server and profile settings.",
    }
}

/// Send a health probe through the supplied connector and report only success or failure.
pub(crate) async fn probe_outbound_http(
    url: &str,
    method: &str,
    outbound: &OutboundConfig,
) -> bool {
    let mut stage = "preparing the health probe";
    perform_http_test(url, method, Some(outbound), &mut stage)
        .await
        .status
        == "pass"
}

async fn perform_http_test(
    url: &str,
    method: &str,
    outbound: Option<&OutboundConfig>,
    stage: &mut &'static str,
) -> TestOutcome {
    let Some(outbound) = outbound else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return TestOutcome::unknown("Invalid test URL".into());
    };
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return TestOutcome::unknown("Use an HTTP or HTTPS URL without credentials".into());
    }
    let Some(authority) = parsed.host_str() else {
        return TestOutcome::unknown("Missing test host".into());
    };
    let host = authority.trim_start_matches('[').trim_end_matches(']');
    let Ok(target_host) = host_from_text(host) else {
        return TestOutcome::unknown("Invalid test host".into());
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    let started = Instant::now();
    *stage = "opening the profile connection";
    let https = parsed.scheme() == "https";
    let require_hybrid = outbound
        .tls()
        .is_some_and(|tls| tls.require_hybrid_key_exchange);
    let dial = async {
        let result = connect_outbound(outbound, Target::new(target_host, port)).await;
        (result, elapsed_ms(started))
    };
    let ((result, connect_ms), prepared) = tokio::join!(dial, async {
        if https {
            ordonnanz_client_core::outbound::prepare_https_policy(require_hybrid).await
        } else {
            Ok(())
        }
    });
    let mut io = match result {
        Ok(io) => io,
        Err(error) => return TestOutcome::unknown(profile_dial_detail(&error).into()),
    };
    let failure = |reason: &str| {
        TestOutcome::fail(
            TestResultView {
                connect_ms: Some(connect_ms),
                detail: format!("TCP ping {connect_ms} ms · {reason}"),
                ..TestResultView::default()
            },
            reason.to_string(),
        )
    };
    let mut https_detail = String::new();
    if https {
        *stage = "establishing HTTPS to the test site";
        if prepared.is_err() {
            return failure("HTTPS trust configuration unavailable");
        }
        match ordonnanz_client_core::outbound::secure_https_stream_with_policy(
            io,
            host,
            require_hybrid,
        )
        .await
        {
            Ok((stream, group)) => {
                io = stream;
                https_detail = format!(" · {}", crate::http_security::exchange_detail(group));
            }
            Err(_) if require_hybrid => {
                return failure("HTTPS handshake failed with hybrid key exchange required");
            }
            Err(_) => return failure("HTTPS handshake or certificate verification failed"),
        }
    }
    // Plain HTTP has no TLS interval. Use the same timestamp for the end of
    // setup and the start of the response so the stages always sum to total.
    let ready_ms = if https {
        elapsed_ms(started)
    } else {
        connect_ms
    };
    let authority = match parsed.port() {
        Some(port) => format!("{authority}:{port}"),
        None => authority.to_owned(),
    };
    let mut path = parsed.path().to_string();
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ordonnanz-test/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    *stage = "sending the HTTP request";
    if io.write_all(request.as_bytes()).await.is_err() || io.flush().await.is_err() {
        return failure("Could not send the HTTP request");
    }
    // Stop at the final response headers. A large or streaming body must not inflate latency.
    *stage = "waiting for HTTP response headers";
    let mut head = Vec::new();
    let mut buffer = [0_u8; 2048];
    let mut received = 0;
    let status = loop {
        if let Some(end) = head.windows(4).position(|part| part == b"\r\n\r\n") {
            let line = String::from_utf8_lossy(&head[..end]);
            let mut fields = line.lines().next().unwrap_or_default().split_whitespace();
            if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
                return failure("Invalid HTTP response");
            }
            let Some(status) = fields
                .next()
                .filter(|code| code.len() == 3)
                .and_then(|code| code.parse::<u16>().ok())
                .filter(|code| (100..600).contains(code))
            else {
                return failure("Invalid HTTP status");
            };
            if status >= 200 || status == 101 {
                break status;
            }
            head.drain(..end + 4);
            continue;
        }
        let Ok(read) = io.read(&mut buffer).await else {
            return failure("Could not read the HTTP response");
        };
        received += read;
        if read == 0 || received > 65_536 {
            return failure("Missing or oversized HTTP response headers");
        }
        head.extend_from_slice(&buffer[..read]);
    };
    let latency_ms = elapsed_ms(started);
    let result = TestResultView {
        connect_ms: Some(connect_ms),
        tls_ms: https.then(|| ready_ms.saturating_sub(connect_ms)),
        response_ms: Some(latency_ms.saturating_sub(ready_ms)),
        latency_ms: Some(latency_ms),
        status_code: Some(status),
        detail: format!(
            "TCP ping {connect_ms} ms · HTTP {status} in {latency_ms} ms{https_detail}"
        ),
        ..TestResultView::default()
    };
    if (200..400).contains(&status) {
        TestOutcome::pass(result)
    } else {
        let error = format!("test endpoint answered HTTP {status}");
        TestOutcome::fail(result, error)
    }
}

const DEFAULT_TCP_DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=4096";
const DEFAULT_TCP_UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";
const TCP_SPEED_SAMPLE_BYTES: usize = 4096;
const UDP_SPEED_PROBES: u8 = 3;
const UDP_ECHO_PAYLOAD_BYTES: usize = 1024;

fn host_from_text(host: &str) -> Result<Host, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(match ip {
            IpAddr::V4(address) => Host::Ipv4(address),
            IpAddr::V6(address) => Host::Ipv6(address),
        })
    } else if host.is_empty() {
        Err("URL has no host".to_string())
    } else {
        Ok(Host::Domain(host.to_string()))
    }
}

async fn open_tcp_speed_stream(
    url: &str,
    outbound: &OutboundConfig,
    stage: &mut &'static str,
) -> Result<(Box<dyn OutboundIo>, String, String), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "Invalid speed test URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("Use an HTTP or HTTPS speed test URL without credentials".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Speed test URL has no host".to_string())?;
    let tls_host = host.trim_start_matches('[').trim_end_matches(']');
    let port = parsed.port_or_known_default().unwrap_or(80);
    let target_host = host_from_text(tls_host)?;
    *stage = "opening the profile connection";
    let mut io = connect_outbound(outbound, Target::new(target_host, port))
        .await
        .map_err(|error| profile_dial_detail(&error).to_string())?;
    if parsed.scheme() == "https" {
        *stage = "establishing HTTPS to the speed test site";
        let require_hybrid = outbound
            .tls()
            .is_some_and(|tls| tls.require_hybrid_key_exchange);
        (io, _) = secure_https_stream_with_policy(io, tls_host, require_hybrid)
            .await
            .map_err(|_| {
                if require_hybrid {
                    "Speed test HTTPS handshake failed with hybrid key exchange required"
                } else {
                    "Speed test HTTPS handshake or certificate verification failed"
                }
                .to_string()
            })?;
    }
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok((io, authority, path))
}

fn format_mbps(bytes: u64, elapsed: Duration) -> String {
    let seconds = elapsed.as_secs_f64().max(0.001);
    format!("{:.2} Mbps", (bytes as f64 * 8.0) / seconds / 1_000_000.0)
}

fn format_transfer_bytes(bytes: u64) -> String {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    if mib >= 1.0 {
        format!("{mib:.2} MiB")
    } else {
        format!("{} B", bytes)
    }
}

fn parse_http_status(headers: &str) -> Option<u16> {
    headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
}

fn header_content_length(headers: &str) -> Option<usize> {
    headers.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    })
}

async fn perform_ping_test(url: &str, outbound: Option<&OutboundConfig>) -> TestOutcome {
    let Some(outbound) = outbound else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return TestOutcome::unknown("invalid test URL".to_string());
    };
    let Some(host) = parsed.host_str() else {
        return TestOutcome::unknown("test URL has no host".to_string());
    };
    let port = parsed.port_or_known_default().unwrap_or(443);
    let target_host = match host_from_text(host) {
        Ok(host) => host,
        Err(error) => return TestOutcome::unknown(error),
    };
    let target = Target::new(target_host, port);
    let started = Instant::now();
    match connect_outbound(outbound, target).await {
        Ok(_) => {
            let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            TestOutcome::pass(TestResultView {
                latency_ms: Some(latency_ms),
                detail: format!("TCP ping to {host}:{port} succeeded in {latency_ms} ms"),
                ..TestResultView::default()
            })
        }
        Err(error) => TestOutcome::unknown(profile_dial_detail(&error).into()),
    }
}

async fn perform_tcp_download_test(
    request: &TestRequest,
    outbound: Option<&OutboundConfig>,
    stage: &mut &'static str,
) -> TestOutcome {
    let Some(outbound) = outbound else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let url = request.url.as_deref().unwrap_or(DEFAULT_TCP_DOWNLOAD_URL);
    let (mut io, host, path) = match open_tcp_speed_stream(url, outbound, stage).await {
        Ok(parsed) => parsed,
        Err(error) => return TestOutcome::unknown(error),
    };
    let request_bytes = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ordonnanz-test/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let started = Instant::now();
    *stage = "sending the download request";
    if let Err(error) = io.write_all(request_bytes.as_bytes()).await {
        return TestOutcome::unknown(format!(
            "tunnel write failed: {}",
            redact(&error.to_string())
        ));
    }
    if let Err(error) = io.flush().await {
        return TestOutcome::unknown(format!(
            "tunnel flush failed: {}",
            redact(&error.to_string())
        ));
    }
    let mut response = Vec::new();
    let mut buffer = [0_u8; TCP_SPEED_SAMPLE_BYTES];
    let mut header_end: Option<usize> = None;
    let mut status = None;
    let mut content_length: Option<usize> = None;
    *stage = "waiting for download response headers";
    loop {
        match io.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&buffer[..read]);
                if header_end.is_none() {
                    if let Some(position) =
                        response.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        header_end = Some(position + 4);
                        let head = String::from_utf8_lossy(&response[..position]);
                        let Some(code) = parse_http_status(&head) else {
                            return TestOutcome::unknown(
                                "Download endpoint returned an invalid HTTP response".into(),
                            );
                        };
                        if !(200..300).contains(&code) {
                            return TestOutcome::fail(
                                TestResultView {
                                    status_code: Some(code),
                                    detail: format!("Download endpoint answered HTTP {code}"),
                                    ..TestResultView::default()
                                },
                                format!("Download endpoint answered HTTP {code}"),
                            );
                        }
                        status = Some(code);
                        content_length = header_content_length(&head);
                        *stage = "receiving the download body";
                    }
                }
                if let Some(end) = header_end {
                    if content_length.is_some_and(|length| response.len() - end >= length) {
                        break;
                    }
                    if response.len() - end >= TCP_SPEED_SAMPLE_BYTES {
                        break;
                    }
                }
                if header_end.is_none() && response.len() > 64 * 1024 {
                    break;
                }
            }
            Err(error) => {
                return TestOutcome::unknown(format!(
                    "tunnel read failed: {}",
                    redact(&error.to_string())
                ));
            }
        }
    }
    let elapsed = started.elapsed();
    let Some(end) = header_end else {
        return TestOutcome::unknown("download endpoint returned no HTTP headers".to_string());
    };
    let Some(status) = status else {
        return TestOutcome::unknown("Download endpoint returned no HTTP status".into());
    };
    let expected = content_length
        .unwrap_or(TCP_SPEED_SAMPLE_BYTES)
        .min(TCP_SPEED_SAMPLE_BYTES);
    let downloaded = (response.len() - end).min(expected);
    if content_length.is_some() && downloaded < expected {
        return TestOutcome::unknown(format!(
            "Download ended after {downloaded} of {expected} expected bytes."
        ));
    }
    if downloaded == 0 {
        return TestOutcome::fail(
            TestResultView {
                status_code: Some(status),
                detail: "Download endpoint returned an empty body".to_string(),
                ..TestResultView::default()
            },
            "download endpoint returned an empty body".to_string(),
        );
    }
    let downloaded = downloaded as u64;
    let bps = ((downloaded as f64 * 8.0) / elapsed.as_secs_f64().max(0.001)).round() as u64;
    TestOutcome::pass(TestResultView {
        status_code: Some(status),
        download_bps: Some(bps),
        latency_ms: Some(elapsed.as_millis().min(u128::from(u64::MAX)) as u64),
        detail: format!(
            "TCP download sample: {} in {} ms ({})",
            format_transfer_bytes(downloaded),
            elapsed.as_millis(),
            format_mbps(downloaded, elapsed)
        ),
        ..TestResultView::default()
    })
}

async fn perform_tcp_upload_test(
    request: &TestRequest,
    outbound: Option<&OutboundConfig>,
    stage: &mut &'static str,
) -> TestOutcome {
    let Some(outbound) = outbound else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let url = request.url.as_deref().unwrap_or(DEFAULT_TCP_UPLOAD_URL);
    let (mut io, host, path) = match open_tcp_speed_stream(url, outbound, stage).await {
        Ok(parsed) => parsed,
        Err(error) => return TestOutcome::unknown(error),
    };
    let headers = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ordonnanz-test/0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {TCP_SPEED_SAMPLE_BYTES}\r\nConnection: close\r\n\r\n"
    );
    let sample = [0_u8; TCP_SPEED_SAMPLE_BYTES];
    let started = Instant::now();
    *stage = "sending the upload request";
    if let Err(error) = io.write_all(headers.as_bytes()).await {
        return TestOutcome::unknown(format!(
            "tunnel write failed: {}",
            redact(&error.to_string())
        ));
    }
    *stage = "sending the upload body";
    if let Err(error) = io.write_all(&sample).await {
        return TestOutcome::unknown(format!(
            "tunnel write failed: {}",
            redact(&error.to_string())
        ));
    }
    if let Err(error) = io.flush().await {
        return TestOutcome::unknown(format!(
            "tunnel flush failed: {}",
            redact(&error.to_string())
        ));
    }
    let mut response_head = Vec::new();
    *stage = "waiting for upload response headers";
    let mut buffer = [0_u8; 4096];
    loop {
        match io.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                response_head.extend_from_slice(&buffer[..read]);
                if response_head.len() >= 4096 {
                    break;
                }
                if response_head.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(error) => {
                return TestOutcome::unknown(format!(
                    "tunnel read failed: {}",
                    redact(&error.to_string())
                ));
            }
        }
    }
    let elapsed = started.elapsed();
    if !response_head.windows(4).any(|window| window == b"\r\n\r\n") {
        return TestOutcome::unknown("Upload endpoint returned no complete HTTP headers".into());
    }
    let head_text = String::from_utf8_lossy(&response_head);
    let Some(status) = parse_http_status(&head_text) else {
        return TestOutcome::unknown("upload endpoint returned no valid HTTP response".to_string());
    };
    if !(200..300).contains(&status) {
        return TestOutcome::fail(
            TestResultView {
                status_code: Some(status),
                detail: format!("Upload endpoint answered HTTP {status}"),
                ..TestResultView::default()
            },
            format!("upload endpoint answered HTTP {status}"),
        );
    }
    let uploaded = TCP_SPEED_SAMPLE_BYTES as u64;
    let bps = ((uploaded as f64 * 8.0) / elapsed.as_secs_f64().max(0.001)).round() as u64;
    TestOutcome::pass(TestResultView {
        status_code: Some(status),
        upload_bps: Some(bps),
        latency_ms: Some(elapsed.as_millis().min(u128::from(u64::MAX)) as u64),
        detail: format!(
            "TCP upload sample: {} in {} ms ({})",
            format_transfer_bytes(uploaded),
            elapsed.as_millis(),
            format_mbps(uploaded, elapsed)
        ),
        ..TestResultView::default()
    })
}

fn parse_udp_echo_target(url: &str) -> Result<(Host, u16), String> {
    let rest = url
        .strip_prefix("udp://")
        .ok_or_else(|| "UDP speed test URL must use udp://host:port".to_string())?;
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| "UDP speed test URL must use udp://host:port".to_string())?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| "UDP speed test URL must use udp://host:port".to_string())?;
    Ok((host_from_text(host)?, port))
}

const DEFAULT_UDP_STUN_HOST: &str = "stun.l.google.com";
const DEFAULT_UDP_STUN_PORT: u16 = 19_302;
const DEFAULT_UDP_STUN_PAYLOAD_BYTES: usize = 1024;
const UDP_SPEED_REPLY_WINDOW: Duration = Duration::from_secs(2);

fn stun_speed_request(index: u16, payload_bytes: usize) -> Vec<u8> {
    let value_len = payload_bytes.saturating_sub(24).max(4);
    let mut padded_len = value_len;
    while !padded_len.is_multiple_of(4) {
        padded_len += 1;
    }
    let attr_len = 4 + padded_len;
    let mut message = vec![0_u8; 20];
    message[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
    message[2..4].copy_from_slice(&(attr_len as u16).to_be_bytes());
    message[4..8].copy_from_slice(&0x2112_A442_u32.to_be_bytes());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| u64::from(duration.subsec_nanos()));
    message[8..16].copy_from_slice(&(nonce ^ u64::from(index)).to_be_bytes());
    message[16..18].copy_from_slice(&index.to_be_bytes());
    message[18] = 0x5a;
    message[19] = 0xa5;
    message.extend_from_slice(&0x8022_u16.to_be_bytes());
    message.extend_from_slice(&(value_len as u16).to_be_bytes());
    message.resize(message.len() + value_len, b'x');
    while message.len() < 20 + attr_len {
        message.push(0);
    }
    message
}

async fn perform_udp_speed_test(
    request: &TestRequest,
    outbound: Option<&OutboundConfig>,
    upload: bool,
    stage: &mut &'static str,
) -> TestOutcome {
    let Some(outbound) = outbound else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let custom_url = request.url.as_deref();
    let (host, port) = if let Some(url) = custom_url {
        match parse_udp_echo_target(url) {
            Ok(target) => target,
            Err(error) => return TestOutcome::unknown(error),
        }
    } else {
        (
            Host::Domain(DEFAULT_UDP_STUN_HOST.to_string()),
            DEFAULT_UDP_STUN_PORT,
        )
    };
    *stage = "opening the profile UDP association";
    let mut client = match connect_outbound_udp(outbound, Target::new(host, port)).await {
        Ok(client) => client,
        Err(error) => {
            return TestOutcome::unknown(format!(
                "tunnel UDP association failed: {}",
                redact(&error.to_string())
            ));
        }
    };
    let protocol = if custom_url.is_some() { "echo" } else { "STUN" };
    *stage = "sending UDP probes";
    let started = Instant::now();
    let mut probes = Vec::new();
    for index in 0..UDP_SPEED_PROBES {
        let payload = if custom_url.is_some() {
            let mut payload = vec![0x5a; UDP_ECHO_PAYLOAD_BYTES];
            payload[0] = index;
            payload
        } else {
            stun_speed_request(u16::from(index), DEFAULT_UDP_STUN_PAYLOAD_BYTES)
        };
        if let Err(error) = client.send(&payload).await {
            return TestOutcome::unknown(format!(
                "UDP {protocol} send failed: {}",
                redact(&error.to_string())
            ));
        }
        probes.push(payload);
    }

    *stage = "waiting for a matching UDP probe reply";
    let deadline = tokio::time::Instant::now() + UDP_SPEED_REPLY_WINDOW;
    let bytes = loop {
        let reply = match tokio::time::timeout_at(deadline, client.recv()).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(error)) => {
                return TestOutcome::unknown(format!(
                    "UDP {protocol} receive failed: {}",
                    redact(&error.to_string())
                ));
            }
            Err(_) => {
                return TestOutcome::unknown(format!(
                    "No matching UDP {protocol} reply in {} s after {UDP_SPEED_PROBES} probes.",
                    UDP_SPEED_REPLY_WINDOW.as_secs()
                ));
            }
        };
        let matching_probe = if custom_url.is_some() {
            probes.iter().find(|probe| **probe == reply)
        } else if reply.len() >= 20
            && reply[..2] == [0x01, 0x01]
            && reply.len() == 20 + usize::from(u16::from_be_bytes([reply[2], reply[3]]))
            && reply[4..8] == 0x2112_A442_u32.to_be_bytes()
        {
            probes.iter().find(|probe| probe[8..20] == reply[8..20])
        } else {
            None
        };
        if let Some(probe) = matching_probe {
            break if upload { probe.len() } else { reply.len() } as u64;
        }
    };
    let elapsed = started.elapsed();
    let bps = ((bytes as f64 * 8.0) / elapsed.as_secs_f64().max(0.001)).round() as u64;
    let direction = if upload { "upload" } else { "download" };
    TestOutcome::pass(TestResultView {
        upload_bps: upload.then_some(bps),
        download_bps: (!upload).then_some(bps),
        latency_ms: Some(elapsed.as_millis().min(u128::from(u64::MAX)) as u64),
        detail: format!(
            "UDP {protocol} {direction} round-trip sample: one verified reply, {} in {} ms ({})",
            format_transfer_bytes(bytes),
            elapsed.as_millis(),
            format_mbps(bytes, elapsed)
        ),
        ..TestResultView::default()
    })
}

async fn perform_dns_test(
    request: &TestRequest,
    runtime: Option<&Runtime>,
    outbound: Option<&OutboundConfig>,
    timeout: Duration,
) -> TestOutcome {
    let Some(runtime) = runtime else {
        return TestOutcome::unknown(
            "no active tunnel runtime; connect a profile first".to_string(),
        );
    };
    let Some(outbound) = outbound.cloned() else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let custom_dns = request
        .url
        .as_ref()
        .filter(|url| url.starts_with("udp://"))
        .cloned();
    let name = request
        .url
        .as_deref()
        .and_then(|url| reqwest::Url::parse(url).ok())
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| "example.com".to_string());
    let snapshot = runtime.snapshot();
    let started = Instant::now();
    let query_name = name.clone();
    let query_name_thread = name.clone();
    // Leave the DNS exchange a small margin inside the overall test budget so the real
    // upstream/framing error is reported instead of racing an outer generic timeout.
    let query_timeout = timeout
        .saturating_sub(Duration::from_millis(500))
        .max(Duration::from_millis(100));
    let join = tokio::task::spawn_blocking(move || {
        // `Handle::block_on` cannot drive IO/timers on a current-thread runtime; use a
        // worker-driven runtime so the DNS upstream timeout and VLESS UDP I/O make progress.
        let query_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|error| format!("cannot start DNS test runtime: {error}"))?;
        let upstream =
            OutboundDnsUpstream::new(outbound, query_timeout, query_runtime.handle().clone());
        let question = Question {
            name: query_name_thread,
            qtype: RecordType::A,
        };
        let now = now_seconds().max(0) as u64;
        let resolve_at = |address: String| {
            let mut pipeline = Pipeline::new(PipelineConfig {
                servers: vec![Server {
                    tag: address.clone(),
                    address: address.clone(),
                    detour: None,
                }],
                final_server: Some(address),
                rules: Vec::new(),
                hosts: HashMap::new(),
                fake_ip: None,
                blocklist: None,
                doh: None,
                options: Default::default(),
            })
            .map_err(|error| redact(&error.to_string()))?;
            pipeline
                .resolve(&question, &upstream, now)
                .map_err(|error| redact(&error.to_string()))
        };
        let (resolution, fallback) = if let Some(address) = custom_dns {
            (resolve_at(address)?, false)
        } else {
            match snapshot.resolve_dns(&question, &upstream, now) {
                Ok(resolution) => (resolution, false),
                Err(DnsError::NoResolver) => (resolve_at("udp://1.1.1.1:53".to_string())?, true),
                Err(error) => return Err(redact(&error.to_string())),
            }
        };
        Ok((
            resolution.answers,
            resolution.server,
            match resolution.source {
                AnswerSource::Hosts => "hosts",
                AnswerSource::FakeIp => "fake_ip",
                AnswerSource::Cache => "cache",
                AnswerSource::CachedStale => "cached_stale",
                AnswerSource::Upstream => "upstream",
            },
            fallback,
        ))
    });
    match tokio::time::timeout(timeout, join).await {
        Ok(Ok(Ok((answers, server, source, fallback)))) => {
            let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let rendered = answers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let server = server.unwrap_or_else(|| "resolver".to_string());
            let fallback_note = if fallback {
                " (fallback public resolver 1.1.1.1:53)"
            } else {
                ""
            };
            let detail = if rendered.is_empty() {
                format!(
                    "DNS A {query_name} returned no addresses via {server} ({source}) in {latency_ms} ms{fallback_note}"
                )
            } else {
                format!(
                    "DNS A {query_name} -> {rendered} via {server} ({source}) in {latency_ms} ms{fallback_note}"
                )
            };
            TestOutcome::pass(TestResultView {
                latency_ms: Some(latency_ms),
                detail,
                ..TestResultView::default()
            })
        }
        Ok(Ok(Err(error))) => TestOutcome::unknown(format!("DNS test failed: {error}")),
        Ok(Err(error)) => TestOutcome::unknown(format!("DNS test worker failed: {error}")),
        Err(_) => TestOutcome::unknown("DNS test timed out".to_string()),
    }
}

async fn perform_exit_ip_test(outbound: Option<&OutboundConfig>, timeout: Duration) -> TestOutcome {
    let Some(outbound) = outbound else {
        return TestOutcome::unknown(
            "no active tunnel outbound; connect a profile first".to_string(),
        );
    };
    let resolved = match tokio::net::lookup_host(("stun.l.google.com", 19302)).await {
        Ok(addresses) => addresses.collect::<Vec<_>>(),
        Err(_) => {
            return TestOutcome::unknown("cannot resolve the STUN endpoint".to_string());
        }
    };
    let Some(server) = resolved
        .iter()
        .find(|address| address.is_ipv4())
        .copied()
        .or_else(|| resolved.first().copied())
    else {
        return TestOutcome::unknown("STUN endpoint resolved to no address".to_string());
    };
    let started = Instant::now();
    match stun_binding_through_outbound(outbound, server, timeout).await {
        Ok(observation) => {
            let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let exit_ip = observation.mapped.ip().to_string();
            TestOutcome::pass(TestResultView {
                latency_ms: Some(latency_ms),
                exit_ip: Some(exit_ip.clone()),
                detail: format!("tunnel egress observed as {exit_ip}"),
                ..TestResultView::default()
            })
        }
        Err(error) => TestOutcome::unknown(format!(
            "tunnel STUN probe failed: {}",
            redact(&error.to_string())
        )),
    }
}

async fn perform_services_test(
    request: &TestRequest,
    outbound: Option<&OutboundConfig>,
    settings: &SettingsDocument,
    timeout: Duration,
    stage: &mut &'static str,
) -> TestOutcome {
    let mut checks = request.services.clone();
    if request.kind == "compound" && !checks.iter().any(|name| name == "latency") {
        checks.insert(0, "latency".to_string());
    }
    if checks.is_empty() {
        return TestOutcome::unknown("no service checks configured".to_string());
    }
    let mut results = Vec::with_capacity(checks.len());
    let mut any_fail = false;
    let mut any_unknown = false;
    for check in checks {
        let outcome = match check.as_str() {
            "latency" => {
                let url = request.url.as_deref().unwrap_or(&settings.testing.url);
                perform_http_test(url, "GET", outbound, stage).await
            }
            "exit_ip" | "stun" => {
                *stage = "checking the exit IP";
                perform_exit_ip_test(outbound, timeout).await
            }
            "dns" => TestOutcome::unknown(
                "tunneled DNS probe requires a configured resolver endpoint".to_string(),
            ),
            "canary" => TestOutcome::unknown("canary probe endpoint is not configured".to_string()),
            "services" => {
                TestOutcome::unknown("nested services check is not supported".to_string())
            }
            _ => TestOutcome::unknown("unsupported service check".to_string()),
        };
        let status = outcome.status.to_string();
        if status == "fail" {
            any_fail = true;
        } else if status == "unknown" {
            any_unknown = true;
        }
        results.push(ServiceResultView {
            name: check,
            status,
            detail: outcome.detail(),
        });
    }
    let status = if any_fail {
        "fail"
    } else if any_unknown {
        "unknown"
    } else {
        "pass"
    };
    let detail = format!(
        "{} service check(s): {}",
        results.len(),
        results
            .iter()
            .map(|result| format!("{}={}", result.name, result.status))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let result = TestResultView {
        service_results: results,
        detail: detail.clone(),
        ..TestResultView::default()
    };
    TestOutcome {
        status,
        result: Some(result),
        error: if status == "pass" { None } else { Some(detail) },
    }
}

async fn run_network_test(
    request: &TestRequest,
    runtime: Option<&Runtime>,
    outbound: Option<&OutboundConfig>,
    settings: &SettingsDocument,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> TestOutcome {
    let mut stage = "preparing the test";
    let operation = async {
        match request.kind.as_str() {
            "url" | "latency" | "gaming_latency" => {
                let url = request.url.as_deref().unwrap_or(&settings.testing.url);
                perform_http_test(url, "GET", outbound, &mut stage).await
            }
            "ping" => {
                let url = request.url.as_deref().unwrap_or(&settings.testing.url);
                stage = "opening the profile connection";
                perform_ping_test(url, outbound).await
            }
            "exit_ip" => {
                stage = "checking the exit IP";
                perform_exit_ip_test(outbound, timeout).await
            }
            "tcp_download" => perform_tcp_download_test(request, outbound, &mut stage).await,
            "tcp_upload" => perform_tcp_upload_test(request, outbound, &mut stage).await,
            "udp_download" => perform_udp_speed_test(request, outbound, false, &mut stage).await,
            "udp_upload" => perform_udp_speed_test(request, outbound, true, &mut stage).await,
            "dns" => {
                stage = "waiting for the DNS resolver";
                perform_dns_test(request, runtime, outbound, timeout).await
            }
            "speed" => TestOutcome::unknown(
                "use tcp_download, tcp_upload, udp_download or udp_upload for speed tests"
                    .to_string(),
            ),
            "services" | "compound" => {
                perform_services_test(request, outbound, settings, timeout, &mut stage).await
            }
            _ => TestOutcome::unknown("unsupported test kind".to_string()),
        }
    };
    // DNS tests wrap a blocking resolver worker with their own timeout; give them a small
    // outer grace so the inner diagnostic wins instead of an outer generic timeout.
    let budget = if request.kind == "dns" {
        timeout + Duration::from_millis(500)
    } else {
        timeout
    };
    let outcome = tokio::select! {
        _ = wait_for_cancel(cancel) => return TestOutcome::cancelled(),
        outcome = tokio::time::timeout(budget, operation) => outcome,
    };
    outcome.unwrap_or_else(|_| {
        let stage = match (stage, request.network_path) {
            ("opening the profile connection", Some(ProfileTestPath::Vpn)) => {
                "opening a stream through the current VPN"
            }
            ("opening the profile connection", Some(ProfileTestPath::Direct)) => {
                "opening the profile connection over direct internet"
            }
            (stage, _) => stage,
        };
        TestOutcome::unknown(format!(
            "Network test timed out after {} s while {stage}.",
            timeout.as_secs(),
        ))
    })
}

fn finish_test_job(backend: &ControlBackend, id: u64, outcome: TestOutcome) {
    let mut state = backend.lock();
    let active_attempt = (state.status.state == "active").then_some(state.attempt);
    let Some(job) = state.test_jobs.iter_mut().find(|job| job.id == id) else {
        return;
    };
    if job.status != "running" {
        return;
    }
    let outcome = if job.connection_attempt.is_some() && job.connection_attempt != active_attempt {
        TestOutcome::unknown("The connection changed. Test again.".into())
    } else {
        outcome
    };
    let kind = job.request.kind.clone();
    job.status = outcome.status.to_string();
    job.finished_at = Some(now_seconds());
    if outcome.status == "pass" {
        job.result = outcome.result;
        job.error = None;
    } else {
        job.result = outcome.result;
        job.error = outcome.error.or_else(|| Some(outcome.status.to_string()));
    }
    push_log(
        &mut state,
        if outcome.status == "pass" {
            "info"
        } else {
            "warn"
        },
        format!("network test {id} ({kind}) {}", outcome.status),
    );
    push_event(
        &mut state,
        "test",
        format!("id={id} kind={kind} status={}", outcome.status),
    );
    let _ = backend.persist(&state);
    backend.test_condvar.notify_all();
}

fn select_test_connector(
    snapshot: &ordonnanz_client_core::RuntimeSnapshot,
    request: &TestRequest,
    settings: &SettingsDocument,
) -> Result<Option<OutboundConfig>, &'static str> {
    if !snapshot.has_balancers() && snapshot.outbound_count() <= 1 {
        return Ok(None);
    }
    if !matches!(
        request.kind.as_str(),
        "url" | "latency" | "gaming_latency" | "ping"
    ) {
        return Err(
            "Use a URL, latency, or ping test for routed profiles. Use the DNS query screen to test routed DNS.",
        );
    }
    let url = request.url.as_deref().unwrap_or(&settings.testing.url);
    let parsed = reqwest::Url::parse(url).map_err(|_| "Enter a valid HTTP or HTTPS test URL.")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("Enter an HTTP or HTTPS test URL without credentials.");
    }
    let host = parsed.host_str().ok_or("The test URL has no host.")?;
    let host = host_from_text(host.trim_matches(['[', ']']))
        .map_err(|_| "The test URL has an invalid host.")?;
    let port = parsed
        .port_or_known_default()
        .ok_or("The test URL has no port.")?;
    let query = match &host {
        Host::Domain(host) => Query::domain(host, port, Network::Tcp),
        Host::Ipv4(address) => Query::ip(IpAddr::V4(*address), port, Network::Tcp),
        Host::Ipv6(address) => Query::ip(IpAddr::V6(*address), port, Network::Tcp),
    };
    let (tag, info) =
        crate::local_proxy::resolve_connection_route(snapshot, &query, query.domain.map(str::trim));
    if let Some(group) = info.balancer {
        if matches!(
            group.selection,
            ordonnanz_client_core::snapshot::BalancerActivity::Unavailable
        ) {
            return Err(
                "The outbound group has no eligible member. Connect the profile and check Balancer health, or configure a backup.",
            );
        }
    }
    match tag.as_str() {
        ordonnanz_config::DIRECT_OUTBOUND => Err(
            "The test destination is routed directly. Choose a URL that uses a tunnel outbound.",
        ),
        ordonnanz_config::REJECT_OUTBOUND => {
            Err("The test destination is blocked by the routing policy.")
        }
        _ => snapshot
            .outbound(&tag)
            .cloned()
            .map(Some)
            .ok_or("The selected outbound has no connector."),
    }
}

impl ControlBackend {
    // Resolve only registered names, never a caller-provided path. An idle test must
    // leave the runtime, profile pointer, routing, resolver and system proxy untouched.
    fn profile_test_runtime(
        &self,
        name: &str,
        request: &TestRequest,
        settings: &SettingsDocument,
    ) -> Result<(OutboundConfig, Option<Arc<Runtime>>), &'static str> {
        let (subscription, route, preferences, attempt) = {
            let state = self.lock();
            if state.cleanup_pending
                || matches!(state.status.state.as_str(), "starting" | "stopping")
            {
                return Err("Wait for the connection change or recovery to finish.");
            }
            if state.status.state == "active" && state.status.profile.as_deref() == Some(name) {
                let routed = state
                    .runtime
                    .as_ref()
                    .map(|runtime| select_test_connector(&runtime.snapshot(), request, settings))
                    .transpose()?
                    .flatten();
                let outbound = routed
                    .or_else(|| state.outbound.clone())
                    .ok_or("Active profile transport is unavailable.")?;
                if settings.requires_hybrid_key_exchange()
                    && !outbound.requires_hybrid_key_exchange()
                {
                    return Err(
                        "Reconnect with the Require policy before testing this active profile.",
                    );
                }
                return Ok((outbound, state.runtime.clone()));
            }
            (
                subscription_profile_path_for_state(&state, &self.state_dir, name),
                state.bypass_route.clone(),
                state.dns_preferences.clone(),
                state.attempt,
            )
        };
        let path = profile_files(&self.profiles_dir)
            .map_err(|_| "Cannot read profiles.")?
            .into_iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, path)| path)
            .or(subscription)
            .ok_or("Selected profile no longer exists.")?;
        let rule_sets_dir = self.state_dir.join("rule-sets");
        let require_hybrid = settings.requires_hybrid_key_exchange();
        if request.network_path.is_none() {
            ensure_profile_rule_sets(&path, route.as_ref(), &rule_sets_dir, require_hybrid).map_err(
                |_| "Cannot load the selected profile rule-sets. Check your network and try again.",
            )?;
        }
        let loaded = load_profile_with_options_and_dns(
            &path,
            None,
            route.as_ref(),
            Some(&rule_sets_dir),
            &preferences,
            require_hybrid,
            settings.connection.private_direct.unwrap_or(true),
        )
        .map_err(|_| "Cannot load the selected profile. Check its configuration.")?;
        if self.lock().attempt != attempt {
            return Err("The connection changed. Test again.");
        }
        let DaemonProfile {
            outbound,
            router,
            dns,
            outbounds,
            balancers,
            observatory,
            ..
        } = loaded;
        let runtime = runtime_from_parts(router, dns, outbounds, balancers, observatory)
            .map_err(|_| "Cannot prepare route tests for this profile.")?;
        let selected =
            select_test_connector(&runtime.snapshot(), request, settings)?.unwrap_or(outbound);
        Ok((selected, Some(Arc::new(runtime))))
    }

    fn explicit_test_egress(
        &self,
        path: ProfileTestPath,
        expected_attempt: u64,
        name: &str,
        profile: &OutboundConfig,
    ) -> Result<Option<TestEgress>, &'static str> {
        let state = self.lock();
        if state.attempt != expected_attempt || state.status.state != "active" {
            return Err("The connection changed. Open the profile test again.");
        }
        match path {
            ProfileTestPath::Vpn => {
                if state.status.profile.as_deref() == Some(name) {
                    // This connector was already selected from the active session for the test
                    // destination. A relay would dial the VPN server from its own exit.
                    return Ok(None);
                }
                let active = state
                    .outbound
                    .clone()
                    .ok_or("The active VPN path is unavailable.")?;
                if profile.uses_quic() && !active.supports_udp_association() {
                    return Err(
                        "The current VPN cannot relay UDP to this profile's server. Use direct internet if available.",
                    );
                }
                let host = host_from_text(profile.server().trim_matches(['[', ']']))
                    .map_err(|_| "The profile server address is invalid.")?;
                Ok(Some(TestEgress::Vpn(
                    Box::new(active),
                    Target::new(host, profile.port()),
                )))
            }
            ProfileTestPath::Direct => {
                if state.settings.connection.kill_switch {
                    return Err("The kill switch blocks direct tests. Choose Use current VPN.");
                }
                let mode = state.settings.connection.mode.clone();
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                let egress = state
                    .tunnel
                    .as_ref()
                    .and_then(|tunnel| tunnel.direct_test_egress());
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
                let egress: Option<Arc<dyn crate::tun_routing::DirectEgress>> = None;
                drop(state);
                let bound = if mode_uses_tun(&mode) {
                    let egress =
                        egress.ok_or("Direct testing is unavailable in this connection mode.")?;
                    let interface = egress.interface().map_err(
                        |_| "No physical network interface is available for a direct test.",
                    )?;
                    Some((egress, interface))
                } else {
                    None
                };
                let endpoint = resolve_outbound_server(profile)
                    .map_err(|_| "Could not resolve the profile server for the direct test.")?;
                Ok(Some(TestEgress::Direct { endpoint, bound }))
            }
        }
    }

    async fn wait_for_test_connection_change(&self, attempt: u64) {
        loop {
            {
                let state = self.lock();
                if state.attempt != attempt || state.status.state != "active" {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn run_test_job(
    backend: Arc<ControlBackend>,
    id: u64,
    request: TestRequest,
    session: (Option<u64>, Option<Arc<Runtime>>, Option<OutboundConfig>),
    settings: SettingsDocument,
    cancel: Arc<AtomicBool>,
) {
    let (connection_attempt, runtime, outbound) = session;
    if connection_attempt.is_some_and(|attempt| {
        let state = backend.lock();
        state.attempt != attempt || state.status.state != "active"
    }) {
        finish_test_job(
            &backend,
            id,
            TestOutcome::unknown("The connection changed. Test again.".into()),
        );
        return;
    }
    let selection = match request.profile.as_deref() {
        Some(name) => backend
            .profile_test_runtime(name, &request, &settings)
            .map(|(outbound, runtime)| (Some(outbound), runtime)),
        None => match runtime {
            Some(runtime) => select_test_connector(&runtime.snapshot(), &request, &settings)
                .map(|selected| (selected.or(outbound), Some(runtime))),
            None => Ok((outbound, None)),
        },
    };
    let (mut outbound, runtime) = match selection {
        Ok(selection) => selection,
        Err(message) => {
            finish_test_job(&backend, id, TestOutcome::unknown(message.into()));
            return;
        }
    };
    let explicit = match (
        request.network_path,
        connection_attempt,
        request.profile.as_deref(),
        outbound.as_ref(),
    ) {
        (Some(path), Some(attempt), Some(name), Some(profile)) => {
            match backend.explicit_test_egress(path, attempt, name, profile) {
                Ok(egress) => egress,
                Err(message) => {
                    finish_test_job(&backend, id, TestOutcome::unknown(message.into()));
                    return;
                }
            }
        }
        (Some(_), _, _, _) => {
            finish_test_job(
                &backend,
                id,
                TestOutcome::unknown("The selected network path is unavailable.".into()),
            );
            return;
        }
        (None, _, _, _) => None,
    };
    let timeout = Duration::from_secs(
        request
            .timeout_secs
            .unwrap_or(settings.testing.timeout_secs)
            .clamp(1, 120),
    );
    let outcome = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(worker) => worker.block_on(async {
            let attempt = connection_attempt;
            let mut relay = if let (Some(egress), Some(outbound)) = (explicit, outbound.as_mut()) {
                match TestRelay::start(outbound, egress).await {
                    Ok(relay) => Some(relay),
                    Err(_) => {
                        return TestOutcome::unknown(
                            "Cannot prepare the selected test path.".into(),
                        );
                    }
                }
            } else {
                None
            };
            let test = async {
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                if request.kind == "gaming_latency" {
                    let tests = {
                        let state = backend.lock();
                        state
                            .tunnel
                            .as_ref()
                            .filter(|_| Some(state.attempt) == attempt)
                            .and_then(|t| t.service_tests())
                    };
                    if let (Some((handle, pool)), Some(config), Some(url)) =
                        (tests, outbound.as_ref(), request.url.as_deref())
                    {
                        let generation = runtime.as_ref().map_or(0, |r| r.generation());
                        return service_tests::run(
                            handle,
                            pool,
                            config.clone(),
                            generation,
                            url,
                            timeout,
                            cancel.clone(),
                        )
                        .await;
                    }
                }
                run_network_test(
                    &request,
                    runtime.as_deref(),
                    outbound.as_ref(),
                    &settings,
                    timeout,
                    cancel.clone(),
                )
                .await
            };
            let test = async {
                if let Some(relay) = &mut relay {
                    tokio::select! {
                        biased;
                        detail = relay.wait_for_failure() => TestOutcome::fail(
                            TestResultView { detail: detail.into(), ..TestResultView::default() },
                            detail.into(),
                        ),
                        outcome = test => outcome,
                    }
                } else {
                    test.await
                }
            };
            if let Some(attempt) = attempt {
                tokio::select! {
                    biased;
                    _ = backend.wait_for_test_connection_change(attempt) => {
                        TestOutcome::unknown("The connection changed. Test again.".into())
                    }
                    outcome = test => outcome,
                }
            } else {
                test.await
            }
        }),
        Err(error) => TestOutcome::unknown(format!("cannot start test runtime: {error}")),
    };
    if cancel.load(Ordering::SeqCst) {
        finish_test_job(&backend, id, TestOutcome::cancelled());
    } else {
        finish_test_job(&backend, id, outcome);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn spawn_tunnel_health_worker(backend: Arc<ControlBackend>) {
    let _ = std::thread::Builder::new()
        .name("ordonnanz-tunnel-health".to_string())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                backend.health_tick();
            }
        });
}

fn spawn_test_worker(backend: Arc<ControlBackend>) {
    std::thread::spawn(move || {
        loop {
            let (dispatches, runtime, outbound, settings) = {
                let mut state = backend.lock();
                let limit = usize::from(state.settings.testing.concurrency.clamp(1, 32));
                let running = state
                    .test_jobs
                    .iter()
                    .filter(|job| job.status == "running")
                    .count();
                let capacity = limit.saturating_sub(running);
                let now = now_seconds();
                let mut dispatches = Vec::new();
                for job in state
                    .test_jobs
                    .iter_mut()
                    .filter(|job| job.status == "queued")
                {
                    if dispatches.len() >= capacity {
                        break;
                    }
                    job.status = "running".to_string();
                    job.started_at = Some(now);
                    dispatches.push((
                        job.id,
                        job.request.clone(),
                        job.connection_attempt,
                        job.cancel.clone(),
                    ));
                }
                (
                    dispatches,
                    state.runtime.clone(),
                    state.outbound.clone(),
                    state.settings.clone(),
                )
            };
            if dispatches.is_empty() {
                let guard = backend.lock();
                let _ = backend
                    .test_condvar
                    .wait_timeout(guard, Duration::from_millis(50));
                continue;
            }
            for (id, request, connection_attempt, cancel) in dispatches {
                let worker_backend = Arc::clone(&backend);
                let runtime = runtime.clone();
                let outbound = outbound.clone();
                let settings = settings.clone();
                std::thread::spawn(move || {
                    run_test_job(
                        worker_backend,
                        id,
                        request,
                        (connection_attempt, runtime, outbound),
                        settings,
                        cancel,
                    );
                });
            }
        }
    });
}

fn start_proxy_for(
    outbound: Option<&OutboundConfig>,
    settings: &SettingsDocument,
    runtime: Option<&Arc<Runtime>>,
    routing_log: Option<RoutingLogSink>,
    traffic: TrafficSink,
    connections: Option<ConnectionSink>,
    ledger: Option<Arc<crate::traces::FlowLedger>>,
) -> Result<Option<LocalProxyHandle>, DaemonError> {
    if !mode_uses_local_proxy(&settings.connection.mode) {
        return Ok(None);
    }
    let Some(outbound) = outbound else {
        return Ok(None);
    };
    let Some(runtime) = runtime else {
        return Ok(None);
    };
    let snapshot = runtime.snapshot();
    if mode_uses_tun(&settings.connection.mode)
        && snapshot.outbound_count() > 1
        && !snapshot.has_pinned_outbounds()
    {
        return Err(DaemonError::config(
            "the tunnel must prepare all outbound endpoints before starting the local proxy",
        ));
    }
    let ip = if settings.connection.allow_lan {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    let address = std::net::SocketAddr::new(ip, settings.connection.proxy_port);
    start_local_proxy_with_ledger(
        address,
        routed_dialer(
            Arc::clone(runtime),
            (mode_uses_tun(&settings.connection.mode) && !snapshot.has_pinned_outbounds())
                .then(|| outbound.clone()),
        ),
        routing_log,
        Some(traffic),
        connections,
        ledger,
        usize::from(settings.connection.max_connections),
    )
    .map(|mut proxy| {
        if !snapshot.has_pinned_outbounds() {
            proxy.start_observatory(Arc::clone(runtime));
        }
        Some(proxy)
    })
    .map_err(|error| {
        DaemonError::new(
            "EPROXY",
            format!("cannot bind local mixed proxy on {address}: {error}"),
            Some("choose another proxy port or stop the process already using it"),
            1,
        )
    })
}

struct ProxySyncContext<'a> {
    manage_os_proxy: bool,
    manage_local_proxy: bool,
    state_dir: &'a Path,
}

fn sync_proxy_after_settings_change(
    state: &mut ControlState,
    previous: &SettingsDocument,
    context: ProxySyncContext<'_>,
    routing_log: Option<RoutingLogSink>,
    traffic: TrafficSink,
    connections: Option<ConnectionSink>,
    ledger: Option<Arc<crate::traces::FlowLedger>>,
) -> Result<(), DaemonError> {
    if !context.manage_local_proxy {
        if let Some(old_os) = state.os_proxy.take() {
            old_os.disable();
        }
        if let Some(old) = state.local_proxy.take() {
            old.stop();
        }
        return Ok(());
    }
    if state.status.state != "active" {
        return Ok(());
    }
    let changed = previous.connection.mode != state.settings.connection.mode
        || previous.connection.proxy_port != state.settings.connection.proxy_port
        || previous.connection.allow_lan != state.settings.connection.allow_lan
        || previous.connection.max_connections != state.settings.connection.max_connections;
    if !changed {
        return Ok(());
    }
    if let Some(old_os) = state.os_proxy.take() {
        old_os.disable();
    }
    if let Some(old) = state.local_proxy.take() {
        old.stop();
    }
    let new_proxy = match start_proxy_for(
        state.outbound.as_ref(),
        &state.settings,
        state.runtime.as_ref(),
        routing_log.clone(),
        Arc::clone(&traffic),
        connections.clone(),
        ledger.clone(),
    ) {
        Ok(proxy) => proxy,
        Err(error) => {
            state.settings = previous.clone();
            state.local_proxy = start_proxy_for(
                state.outbound.as_ref(),
                previous,
                state.runtime.as_ref(),
                routing_log.clone(),
                Arc::clone(&traffic),
                connections.clone(),
                ledger.clone(),
            )
            .ok()
            .flatten();
            if context.manage_os_proxy
                && mode_uses_os_proxy(&previous.connection.mode)
                && state.local_proxy.is_some()
            {
                state.os_proxy =
                    OsProxy::enable(previous.connection.proxy_port, context.state_dir).ok();
            }
            return Err(error);
        }
    };
    let new_os = if context.manage_os_proxy
        && mode_uses_os_proxy(&state.settings.connection.mode)
        && new_proxy.is_some()
    {
        match OsProxy::enable(state.settings.connection.proxy_port, context.state_dir) {
            Ok(os) => Some(os),
            Err(error) => {
                drop(new_proxy);
                state.settings = previous.clone();
                state.local_proxy = start_proxy_for(
                    state.outbound.as_ref(),
                    previous,
                    state.runtime.as_ref(),
                    routing_log,
                    traffic,
                    connections,
                    ledger,
                )
                .ok()
                .flatten();
                if mode_uses_os_proxy(&previous.connection.mode) && state.local_proxy.is_some() {
                    state.os_proxy =
                        OsProxy::enable(previous.connection.proxy_port, context.state_dir).ok();
                }
                return Err(error);
            }
        }
    } else {
        None
    };
    state.local_proxy = new_proxy;
    state.os_proxy = new_os;
    Ok(())
}

impl ControlBackend {
    /// Collect the OS network map plus fresh third-party detection, conflicts and orphans.
    fn collect_network_state(
        &self,
    ) -> Result<
        (
            NetworkMapResponse,
            crate::detected_apps::PlatformObservations,
            crate::detected_apps::ConflictContext,
        ),
        DaemonError,
    > {
        #[cfg(target_os = "windows")]
        let probes = crate::network_map::WindowsNetworkProbes::collect().unwrap_or_default();
        let mut map = crate::network_map::collect_network_map(
            &proxy_environment_from_process(),
            #[cfg(target_os = "windows")]
            &probes,
        )
        .map_err(|error| {
            DaemonError::new(
                "EIO",
                redact(&error),
                Some("network map requires standard OS networking tools to be available"),
                1,
            )
        })?;
        let (observations, mut notes) = crate::detected_apps::collect_observations(
            #[cfg(target_os = "windows")]
            &probes,
        );
        let detected_apps = crate::detected_apps::correlate(
            crate::detected_apps::SIGNATURES,
            &observations.processes,
            &observations.listeners,
            &observations.installed,
        );
        let context = {
            let state = self.lock();
            crate::detected_apps::ConflictContext {
                local_proxy_port: state.settings.connection.proxy_port,
                tunnel_active: state.status.state == "active",
            }
        };
        map.conflicts = crate::detected_apps::evaluate_conflicts(
            &map.proxy,
            &detected_apps,
            &map.default_routes,
            &map.interfaces,
            &context,
        );
        map.orphans = crate::detected_apps::detect_orphans(
            crate::detected_apps::SIGNATURES,
            &observations.processes,
            &observations.listeners,
            &detected_apps,
            &map.proxy,
            &map.default_routes,
            &map.interfaces,
            &context,
            std::process::id(),
        );
        map.detected_apps = detected_apps;
        map.notes.append(&mut notes);
        Ok((map, observations, context))
    }

    fn validate_native_mode_available(
        &self,
        settings: &SettingsDocument,
    ) -> Result<(), DaemonError> {
        if settings.connection.mode == "native" && !self.ne_ipc_available {
            return Err(DaemonError::new(
                "EINVAL",
                "native macOS VPN mode requires the Network Extension IPC socket",
                Some("start ordonnanzd from the macOS desktop host or use system-proxy mode"),
                64,
            ));
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn prepare_ne_session(
        &self,
        profile_hint: Option<&str>,
    ) -> Result<NeSessionSpec, DaemonError> {
        if self.lock().settings.connection.mode != "native" {
            return Err(DaemonError::new(
                "EINVAL",
                "native macOS VPN mode is not enabled in settings",
                Some("open Permissions and run the native macOS VPN setup first"),
                64,
            ));
        }
        let desired = profile_hint
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string);
        let already_active = {
            let state = self.lock();
            state.status.state == "active"
                && state.outbound.is_some()
                && desired
                    .as_deref()
                    .is_none_or(|name| state.status.profile.as_deref() == Some(name))
        };
        if !already_active {
            self.up(UpRequest {
                profile: desired.clone(),
                wait: Some(true),
                ..UpRequest::default()
            })?;
        }
        let mut outbound = {
            let state = self.lock();
            state
                .outbound
                .clone()
                .ok_or_else(|| DaemonError::new("ENOENT", "no active tunnel outbound", None, 1))?
        };
        // Resolve before the provider installs the tunnel routes, then pin the transport to
        // the address the provider will exclude from the tunnel so the dialer cannot loop.
        let resolved = match resolve_outbound_server(&outbound) {
            Ok(resolved) => resolved,
            Err(error) => {
                if !already_active {
                    let _ = self.down(DownRequest {
                        force: Some(true),
                        reconcile: None,
                    });
                }
                return Err(DaemonError::new(
                    "ENOTFOUND",
                    format!(
                        "cannot resolve outbound server before activating the Network Extension: {error}"
                    ),
                    Some("check network connectivity and the profile server address"),
                    1,
                ));
            }
        };
        let server_ip = resolved.ip().to_string();
        outbound.pin_server(resolved);
        let mut state = self.lock();
        if state.status.state != "active" {
            return Err(DaemonError::new(
                "ENOENT",
                "tunnel session ended while resolving the outbound server",
                None,
                1,
            ));
        }
        state.outbound = Some(outbound.clone());
        Ok(NeSessionSpec {
            outbound,
            netstack: tun_config(&state.settings),
            server_ip,
        })
    }

    /// Resolve one captured DNS query through the active snapshot and tunneled upstream.
    ///
    /// Runs on a blocking worker outside the packet loop. The question name, type and
    /// exchange outcome are recorded in the routing log without raw query bytes or
    /// credentials; failures map to a bounded SERVFAIL or block response.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn resolve_ne_dns(&self, query: &[u8]) -> Option<NeDnsReply> {
        let parsed = match ordonnanz_client_core::dns_server::parse_query(query) {
            Ok(parsed) => parsed,
            Err(_) if query.len() >= 12 => {
                let mut response = vec![0_u8; 12];
                response[0..2].copy_from_slice(&query[0..2]);
                let flags = u16::from_be_bytes([query[2], query[3]]);
                let response_flags = 0x8000 | (flags & 0x0100) | 0x0080 | 1;
                response[2..4].copy_from_slice(&response_flags.to_be_bytes());
                return Some(NeDnsReply {
                    response,
                    observation: None,
                });
            }
            Err(_) => return None,
        };
        let (snapshot, outbound, timeout) = {
            let state = self.lock();
            let runtime = state.runtime.as_ref()?;
            let outbound = state.outbound.clone()?;
            (
                runtime.snapshot(),
                outbound,
                Duration::from_secs(state.settings.testing.timeout_secs.clamp(1, 10)),
            )
        };
        let query = query.to_vec();
        let routing_logs = Arc::clone(&self.routing_logs);
        // The synchronous pipeline drives its own runtime handle. Run it on a fresh OS thread
        // with no outer Tokio context, and use a multi-thread runtime so IO/timers keep
        // running while the blocking upstream call waits on the handle.
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .ok()?;
            let upstream = OutboundDnsUpstream::new(outbound, timeout, runtime.handle().clone());
            let now = now_seconds().max(0) as u64;
            let qtype_label = match parsed.question.qtype {
                RecordType::A => "A",
                RecordType::Aaaa => "AAAA",
            };
            let qname = parsed.question.name.clone();
            let started = Instant::now();
            let mut observation = None;
            let response = match snapshot.resolve_dns(&parsed.question, &upstream, now) {
                Ok(resolution) => {
                    let answers: Vec<String> =
                        resolution.answers.iter().map(ToString::to_string).collect();
                    let summary = if answers.is_empty() {
                        "no addresses".to_string()
                    } else {
                        answers.join(", ")
                    };
                    routing_logs.record(
                        "info",
                        "dns",
                        format!(
                            "dns: exchanged {qtype_label} {qname} -> {summary} ({}ms)",
                            elapsed_ms(started)
                        ),
                    );
                    let response = ordonnanz_client_core::dns_server::encode_response(
                        &query,
                        parsed.question_end,
                        &resolution.answers,
                        ordonnanz_client_core::domain_cache::ANSWER_TTL_SECS,
                        0,
                    );
                    observation = Some((qname, resolution));
                    response
                }
                Err(DnsError::Blocked { kind, .. }) | Err(DnsError::BlockedCname { kind, .. }) => {
                    routing_logs.record(
                        "warn",
                        "dns",
                        format!("dns: {qtype_label} {qname} blocked by policy ({kind})"),
                    );
                    if kind == "null_ip" {
                        let null = match parsed.question.qtype {
                            RecordType::A => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                            RecordType::Aaaa => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                        };
                        ordonnanz_client_core::dns_server::encode_response(
                            &query,
                            parsed.question_end,
                            &[null],
                            0,
                            0,
                        )
                    } else {
                        let rcode = if kind == "refused" { 5 } else { 3 };
                        ordonnanz_client_core::dns_server::encode_response(
                            &query,
                            parsed.question_end,
                            &[],
                            0,
                            rcode,
                        )
                    }
                }
                Err(error) => {
                    routing_logs.record(
                        "warn",
                        "dns",
                        format!(
                            "dns: {qtype_label} {qname} failed: {}",
                            redact(&error.to_string())
                        ),
                    );
                    ordonnanz_client_core::dns_server::encode_response(
                        &query,
                        parsed.question_end,
                        &[],
                        0,
                        2,
                    )
                }
            };
            Some(NeDnsReply {
                response,
                observation,
            })
        })
        .join()
        .ok()
        .flatten()
    }

    pub(crate) fn flow_observer(&self) -> Arc<dyn ordonnanz_client_core::FlowObserver> {
        self.traces.observer()
    }

    pub(crate) fn flow_spans(&self) -> Vec<FlowSpan> {
        self.traces.sorted_spans()
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn register_ne_shutdown(&self, sender: tokio::sync::watch::Sender<bool>) {
        let mut guard = match self.ne_shutdown.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(sender);
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn clear_ne_shutdown(&self) {
        let mut guard = match self.ne_shutdown.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = None;
    }

    fn signal_ne_shutdown(&self) {
        let sender = {
            let mut guard = match self.ne_shutdown.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.take()
        };
        if let Some(sender) = sender {
            let _ = sender.send(true);
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn end_ne_session(&self) {
        let active = {
            let state = self.lock();
            state.status.state != "idle"
        };
        if active {
            let _ = self.down(DownRequest {
                force: Some(true),
                reconcile: None,
            });
        }
    }

    fn validate_bypass_request(request: &BypassResolveRequest) -> Result<(), DaemonError> {
        if request.preset.is_some() == request.source.is_some() {
            return Err(DaemonError::invalid(
                "provide exactly one of preset or source",
            ));
        }
        if request
            .base_config
            .as_ref()
            .is_some_and(|base| !base.is_object())
        {
            return Err(DaemonError::invalid("base_config must be a JSON object"));
        }
        Ok(())
    }

    fn bypass_base_config(
        &self,
        base_config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, DaemonError> {
        if let Some(base) = base_config {
            if !base.is_object() {
                return Err(DaemonError::invalid("base_config must be a JSON object"));
            }
            return Ok(base);
        }
        let applied = self.lock().applied_config.clone();
        if let Some(applied) = applied {
            return Ok(applied);
        }
        Ok(serde_json::json!({
            "config_version": 1,
            "dns": {
                "servers": [
                    { "tag": "system", "address": "local" },
                    { "tag": "remote-doh", "address": "https://1.1.1.1/dns-query" }
                ],
                "rules": [],
                "final": "remote-doh"
            },
            "outbounds": [
                { "type": "vless", "tag": "proxy", "server": "edge.example.com", "server_port": 443 }
            ],
            "route": { "rules": [], "final": "proxy" }
        }))
    }

    fn merge_bypass_config(
        &self,
        mut base: serde_json::Value,
        resolved: &mut crate::routing_bypass::ResolvedBypass,
    ) -> Result<serde_json::Value, DaemonError> {
        let proxy_target = base
            .get("route")
            .and_then(|route| route.get("final"))
            .and_then(serde_json::Value::as_str)
            .filter(|tag| !tag.is_empty() && !matches!(*tag, "direct" | "reject"))
            .map(str::to_string)
            .or_else(|| {
                base.get("outbounds")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|outbounds| {
                        outbounds.iter().find_map(|outbound| {
                            outbound
                                .get("tag")
                                .and_then(serde_json::Value::as_str)
                                .filter(|tag| !matches!(*tag, "direct" | "reject"))
                                .map(str::to_string)
                        })
                    })
            })
            .unwrap_or_else(|| "proxy".to_string());
        if proxy_target != "proxy" {
            for rule in &mut resolved.rules {
                if rule.outbound.as_deref() == Some("proxy") {
                    rule.outbound = Some(proxy_target.clone());
                }
            }
            if resolved.final_outbound == "proxy" {
                resolved.final_outbound = proxy_target;
            }
        }
        let Some(object) = base.as_object_mut() else {
            return Err(DaemonError::invalid("base_config must be a JSON object"));
        };
        let route = object
            .entry("route".to_string())
            .or_insert_with(|| serde_json::json!({}));
        let Some(route_object) = route.as_object_mut() else {
            return Err(DaemonError::invalid("base_config route must be an object"));
        };
        route_object.insert(
            "rules".to_string(),
            serde_json::to_value(&resolved.rules).map_err(|error| {
                DaemonError::config(format!("cannot encode bypass rules: {error}"))
            })?,
        );
        route_object.insert(
            "final".to_string(),
            serde_json::Value::String(resolved.final_outbound.clone()),
        );
        Ok(base)
    }

    fn prepare_bypass_runtime(
        &self,
        route: Option<&RouteConfig>,
    ) -> Result<Option<PreparedBypassRuntime>, DaemonError> {
        let (name, path, runtime, dns_preferences, private_direct) = {
            let state = self.lock();
            if state.status.state != "active" {
                return Ok(None);
            }
            let Some(name) = state.status.profile.clone() else {
                return Ok(None);
            };
            let Some(runtime) = state.runtime.as_ref().map(Arc::clone) else {
                return Ok(None);
            };
            let path = profile_files(&self.profiles_dir)?
                .into_iter()
                .find(|(candidate, _)| candidate == &name)
                .map(|(_, path)| path)
                .or_else(|| subscription_profile_path_for_state(&state, &self.state_dir, &name))
                .ok_or_else(|| {
                    DaemonError::not_found(format!("active profile `{name}` file is missing"))
                })?;
            (
                name,
                path,
                runtime,
                state.dns_preferences.clone(),
                state.settings.connection.private_direct.unwrap_or(true),
            )
        };
        let rule_sets_dir = self.state_dir.join("rule-sets");
        let require_hybrid = self.lock().requires_hybrid_key_exchange();
        ensure_profile_rule_sets(&path, route, &rule_sets_dir, require_hybrid).map_err(
            |error| {
                DaemonError::config(format!(
                    "active profile `{name}` cannot load these rule-sets: {}",
                    redact(&error.message)
                ))
            },
        )?;
        let _ = self.traces.load_geo(self.state_dir.clone(), None, false);
        let profile = load_profile_with_options_and_dns(
            &path,
            None,
            route,
            Some(&rule_sets_dir),
            &dns_preferences,
            require_hybrid,
            private_direct,
        )
        .map_err(|error| {
            DaemonError::config(format!(
                "active profile `{name}` cannot use these bypass rules: {}",
                redact(&format!("{error:#}"))
            ))
        })?;
        let DaemonProfile {
            dns,
            router,
            outbounds,
            ..
        } = profile;
        let snapshot = runtime.snapshot();
        if snapshot.has_balancers() || snapshot.observatory().is_some() {
            return Err(DaemonError::config(
                "reconnect with a profile without balancing to apply these bypass rules",
            ));
        }
        if !snapshot.can_reuse_outbounds(&outbounds) {
            return Err(DaemonError::config(
                "reconnect to activate an outbound added or changed in the profile",
            ));
        }
        let pipeline = Pipeline::new(dns).map_err(|error| {
            DaemonError::config(format!(
                "cannot compile the active profile DNS pipeline: {}",
                redact(&error.to_string())
            ))
        })?;
        Ok(Some(PreparedBypassRuntime {
            profile: name,
            runtime,
            router,
            pipeline,
        }))
    }

    fn commit_bypass_route(
        &self,
        route: RouteConfig,
        prepared: Option<PreparedBypassRuntime>,
        rule_count: usize,
        rule_set_count: usize,
    ) -> Result<(), DaemonError> {
        let mut state = self.lock();
        let mut runtime_generation = None;
        if let Some(prepared) = prepared {
            let active = state.status.state == "active"
                && state.status.profile.as_deref() == Some(prepared.profile.as_str());
            let same_runtime = state
                .runtime
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &prepared.runtime));
            if active && !same_runtime {
                return Err(DaemonError::new(
                    "EIO",
                    "active runtime changed while applying bypass rules",
                    Some("retry the bypass download"),
                    1,
                ));
            }
            if active {
                let generation = prepared.runtime.replace(prepared.router, prepared.pipeline);
                state.status.generation = generation;
                runtime_generation = Some(generation);
            }
        }
        state.bypass_route = Some(route);
        push_log(
            &mut state,
            "info",
            match runtime_generation {
                Some(generation) => format!(
                    "bypass routing applied ({rule_count} rule(s), {rule_set_count} rule-set(s)); runtime generation {generation}"
                ),
                None => format!(
                    "bypass routing saved ({rule_count} rule(s), {rule_set_count} rule-set(s)); active on next connection"
                ),
            },
        );
        push_event(
            &mut state,
            "bypass",
            match runtime_generation {
                Some(generation) => format!(
                    "rules={rule_count} rule_sets={rule_set_count} runtime_generation={generation}"
                ),
                None => format!("rules={rule_count} rule_sets={rule_set_count} saved=1"),
            },
        );
        self.persist(&state)
    }

    fn check_iran_hosted_domains(
        &self,
        require_hybrid: bool,
    ) -> Result<ordonnanz_control::daemon::BypassRuleSetView, DaemonError> {
        let _fetch = self
            .hosted_domains
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        crate::routing_bypass::iran_hosted_domains(
            &self.state_dir.join("rule-sets"),
            require_hybrid,
        )
        .map_err(DaemonError::config)
    }

    fn refresh_iran_hosted_domains(&self) -> Result<(), DaemonError> {
        let (previous, require_hybrid, config_generation) = {
            let state = self.lock();
            let Some(mut route) = state.bypass_route.clone() else {
                return Ok(());
            };
            if crate::routing_bypass::iran_bypass_rule(&mut route.rules).is_none() {
                return Ok(());
            }
            (
                route,
                state.requires_hybrid_key_exchange(),
                state.config_generation,
            )
        };
        let hosted = self.check_iran_hosted_domains(require_hybrid)?;
        let mut route = previous.clone();
        let Some(rule) = crate::routing_bypass::iran_bypass_rule(&mut route.rules) else {
            return Ok(());
        };
        if !crate::routing_bypass::set_iran_hosted_tag(rule, &hosted.tag) {
            return Ok(());
        }
        let Ok(_admission) = self.admission.try_lock() else {
            return Ok(());
        };
        let _lifecycle = self.lifecycle_lock();
        {
            let state = self.lock();
            if state.status.state == "starting"
                || state.bypass_route.as_ref() != Some(&previous)
                || state.config_generation != config_generation
                || state.requires_hybrid_key_exchange() != require_hybrid
            {
                return Ok(());
            }
        }
        let prepared = self.prepare_bypass_runtime(Some(&route))?;
        let mut state = self.lock();
        if state.bypass_route.as_ref() != Some(&previous)
            || state.config_generation != config_generation
            || state.requires_hybrid_key_exchange() != require_hybrid
        {
            return Ok(());
        }
        let mut updated_config = state.applied_config.clone();
        let displayed_rules = updated_config
            .as_mut()
            .and_then(|config| config.pointer_mut("/route/rules"));
        if let Some(value) = displayed_rules {
            let mut rules: Vec<ordonnanz_config::RouteRule> = serde_json::from_value(value.clone())
                .map_err(|_| DaemonError::config("cannot read the saved routing rules"))?;
            if let Some(rule) = crate::routing_bypass::iran_bypass_rule(&mut rules) {
                crate::routing_bypass::set_iran_hosted_tag(rule, &hosted.tag);
                *value = serde_json::to_value(rules)
                    .map_err(|_| DaemonError::config("cannot encode updated routing rules"))?;
            }
        }
        let old_config = std::mem::replace(&mut state.applied_config, updated_config);
        state.bypass_route = Some(route);
        if let Err(error) = self.persist(&state) {
            state.bypass_route = Some(previous);
            state.applied_config = old_config;
            return Err(error);
        }
        if let Some(prepared) = prepared {
            state.status.generation = prepared.runtime.replace(prepared.router, prepared.pipeline);
        }
        push_log(&mut state, "info", "Bypass Iran hosted domains refreshed");
        push_event(&mut state, "bypass", "Bypass Iran hosted domains refreshed");
        Ok(())
    }

    fn execute_bypass(
        &self,
        request: BypassResolveRequest,
        progress: &mut dyn FnMut(crate::routing_bypass::BypassProgress),
    ) -> Result<BypassResolveResponse, DaemonError> {
        Self::validate_bypass_request(&request)?;
        let allow_private = request.allow_private.unwrap_or(false);
        let base = self.bypass_base_config(request.base_config.clone())?;
        let security = base
            .get("security")
            .map(|value| serde_json::from_value::<ordonnanz_config::SecurityConfig>(value.clone()))
            .transpose()
            .map_err(|_| {
                DaemonError::config("invalid security settings in bypass base configuration")
            })?;
        let policy = crate::http_security::FetchPolicy {
            allow_private,
            require_hybrid: self.lock().requires_hybrid_key_exchange()
                || security.is_some_and(|security| {
                    security.post_quantum_policy == ordonnanz_config::PostQuantumPolicy::Require
                }),
        };
        let mut resolved = crate::routing_bypass::resolve_source_with_progress(
            request.preset.as_deref(),
            request.source.as_deref(),
            policy,
            progress,
        )
        .map_err(|error| {
            DaemonError::new(
                "EBYPASS",
                redact(&error),
                Some("use a public profile URL or an inline route profile"),
                1,
            )
        })?;
        if request.preset.as_deref() == Some("bypass-iran") {
            progress(crate::routing_bypass::BypassProgress {
                stage: "resolving-rule-sets",
                message: "Checking the latest hosted-domain list…".into(),
                progress: 79,
                downloaded_files: 0,
                downloaded_bytes: 0,
            });
            let hosted = self.check_iran_hosted_domains(policy.require_hybrid)?;
            let rule = crate::routing_bypass::iran_bypass_rule(&mut resolved.rules)
                .ok_or_else(|| DaemonError::config("Bypass Iran has no direct domain rule"))?;
            crate::routing_bypass::set_iran_hosted_tag(rule, &hosted.tag);
            resolved.rule_sets.push(hosted);
        }
        let rule_count = resolved.rules.len();
        let rule_set_count = resolved.rule_sets.len();
        progress(crate::routing_bypass::BypassProgress {
            stage: "validating",
            message: "Building and validating route configuration…".to_string(),
            progress: 82,
            downloaded_files: 0,
            downloaded_bytes: 0,
        });
        let mut config = self.merge_bypass_config(base, &mut resolved)?;
        let optimizer_domains = self.lock().optimizer_direct_domains.clone();
        let added_optimizer_rules = ensure_optimizer_direct_rules(&mut config, &optimizer_domains)?;
        let rule_count = rule_count + added_optimizer_rules;
        let apply = request.apply == Some(true);
        progress(crate::routing_bypass::BypassProgress {
            stage: if apply { "applying" } else { "validating" },
            message: if apply {
                "Validating and applying configuration…".to_string()
            } else {
                "Validating configuration…".to_string()
            },
            progress: 90,
            downloaded_files: 0,
            downloaded_bytes: 0,
        });
        let rule_sets_dir = self.state_dir.join("rule-sets");
        crate::routing_bypass::store_rule_sets(&rule_sets_dir, &resolved.rule_set_payloads)
            .map_err(|error| {
                DaemonError::new(
                    "EBYPASS",
                    redact(&error),
                    Some("check that the daemon state directory is writable"),
                    1,
                )
            })?;
        let _ = self.traces.load_geo(self.state_dir.clone(), None, false);
        let route: RouteConfig = serde_json::from_value(
            config.get("route").cloned().unwrap_or_default(),
        )
        .map_err(|error| {
            DaemonError::config(format!("cannot read the merged bypass route: {error}"))
        })?;
        let prepared_runtime = if apply {
            self.prepare_bypass_runtime(Some(&route))?
        } else {
            None
        };
        let outcome = self.apply_configuration(
            ApplyRequest {
                config: config.clone(),
                dry_run: !apply,
            },
            false,
        )?;
        if outcome.applied && apply {
            self.commit_bypass_route(route, prepared_runtime, rule_count, rule_set_count)?;
        }
        Ok(BypassResolveResponse {
            name: resolved.name,
            source_label: resolved.source_label,
            config,
            rule_count,
            rule_set_count,
            rule_sets: resolved.rule_sets,
            skipped_rules: resolved.skipped_rules,
            valid: outcome.valid,
            applied: outcome.applied,
            generation: outcome.generation,
            diagnostics: outcome.diagnostics,
        })
    }

    fn apply_configuration(
        &self,
        mut request: ApplyRequest,
        clear_removed_country_bypass: bool,
    ) -> Result<ApplyResponse, DaemonError> {
        let optimizer_domains = self.lock().optimizer_direct_domains.clone();
        ensure_optimizer_direct_rules(&mut request.config, &optimizer_domains)?;
        let raw = serde_json::to_string_pretty(&request.config).map_err(|error| {
            DaemonError::invalid(format!("cannot encode configuration: {error}"))
        })?;
        let checked = check_str(&raw);
        let diagnostics: Vec<DiagnosticView> = checked
            .diagnostics
            .iter()
            .map(|diagnostic| DiagnosticView {
                code: diagnostic.code.as_str().to_string(),
                severity: match diagnostic.severity {
                    Severity::Error => "error".to_string(),
                    Severity::Warning => "warning".to_string(),
                    _ => "info".to_string(),
                },
                pointer: diagnostic.pointer.clone(),
                message: diagnostic.message.clone(),
                detail: diagnostic.detail.clone(),
            })
            .collect();
        let valid = !checked.has_errors();
        if !request.dry_run && valid {
            let mut tags = Vec::new();
            collect_standard_rule_set_tags_from_config(&request.config, &mut tags);
            let validated = ordonnanz_config::load_str(&raw)
                .map_err(|_| DaemonError::config("cannot load checked configuration"))?;
            let require_hybrid = validated.config().requires_hybrid_key_exchange()
                || self.lock().settings.requires_hybrid_key_exchange();
            crate::routing_bypass::ensure_standard_rule_sets(
                &self.state_dir.join("rule-sets"),
                &tags,
                require_hybrid,
            )
            .map_err(|error| {
                DaemonError::config(redact(&format!("cannot load routing rule-sets: {error}")))
            })?;
        }
        let _ = self.traces.load_geo(self.state_dir.clone(), None, false);
        let applied = valid && !request.dry_run;
        let removing_country_bypass = clear_removed_country_bypass && applied && {
            let new_route = request
                .config
                .get("route")
                .and_then(|route| serde_json::from_value::<RouteConfig>(route.clone()).ok());
            let country = new_route
                .as_ref()
                .and_then(|route| crate::routing_bypass::bypass_country(&route.rules));
            self.lock()
                .bypass_route
                .as_ref()
                .and_then(|route| crate::routing_bypass::bypass_country(&route.rules))
                .is_some_and(|active| country != Some(active))
        };
        let _admission = if removing_country_bypass {
            Some(self.admission.try_lock().map_err(|_| {
                DaemonError::config(
                    "wait for the connection change before removing the country bypass",
                )
            })?)
        } else {
            None
        };
        let _lifecycle = removing_country_bypass.then(|| self.lifecycle_lock());
        let prepared = if removing_country_bypass {
            if self.lock().status.state == "starting" {
                return Err(DaemonError::config(
                    "wait for the connection to finish starting",
                ));
            }
            self.prepare_bypass_runtime(None)?
        } else {
            None
        };
        let mut state = self.lock();
        let diff = describe_diff(state.applied_config.as_ref(), &request.config);
        if applied {
            state.config_generation = state.config_generation.saturating_add(1);
            let generation = state.config_generation;
            if removing_country_bypass {
                state.bypass_route = None;
                if let Some(prepared) = prepared {
                    state.status.generation =
                        prepared.runtime.replace(prepared.router, prepared.pipeline);
                }
            }
            state.applied_config = Some(request.config);
            push_log(
                &mut state,
                "info",
                format!("configuration applied; generation {generation}"),
            );
            push_event(&mut state, "apply", format!("generation={generation}"));
            let revision = state
                .profiles
                .current_pointer()
                .map_or(generation, |pointer| pointer.revision);
            let current = state.status.state.clone();
            record_state_event(
                &mut state,
                revision,
                &current,
                &current,
                format!("config applied generation={generation}"),
            );
            let _ = self.metrics.increment(METRIC_CONFIG_APPLIES, &[]);
            let _ = self.metrics.increment(METRIC_STATE_TRANSITIONS, &[]);
            self.persist(&state)?;
        }
        Ok(ApplyResponse {
            valid,
            dry_run: request.dry_run,
            applied,
            generation: state.config_generation,
            diagnostics,
            diff,
        })
    }

    fn update_bypass_job(&self, id: u64, update: impl FnOnce(&mut BypassJobView)) {
        let mut state = self.lock();
        if let Some(job) = state.bypass_jobs.get_mut(&id) {
            update(job);
        }
    }

    fn run_bypass_job(&self, id: u64, request: BypassResolveRequest) {
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        let mut progress = |event: crate::routing_bypass::BypassProgress| {
            if matches!(event.stage, "fetching-profile" | "resolving-rule-sets") {
                files = event.downloaded_files;
                bytes = event.downloaded_bytes;
            }
            self.update_bypass_job(id, |job| {
                job.stage = event.stage.to_string();
                job.message = event.message;
                job.progress = event.progress;
                job.downloaded_files = files;
                job.downloaded_bytes = bytes;
            });
        };
        match self.execute_bypass(request, &mut progress) {
            Ok(result) => {
                let message = if result.applied {
                    format!(
                        "{} downloaded and applied ({} rule(s), {} rule-set(s)).",
                        result.name, result.rule_count, result.rule_set_count
                    )
                } else if result.valid {
                    format!(
                        "{} downloaded ({} rule(s), {} rule-set(s)); not applied.",
                        result.name, result.rule_count, result.rule_set_count
                    )
                } else {
                    format!(
                        "{} downloaded, but validation found {} error(s); not applied.",
                        result.name,
                        result.diagnostics.len()
                    )
                };
                self.update_bypass_job(id, |job| {
                    job.status = "completed".to_string();
                    job.stage = "done".to_string();
                    job.progress = 100;
                    job.message = message;
                    job.result = Some(result);
                    job.finished_at = Some(now_seconds());
                });
            }
            Err(error) => {
                let message = redact(&error.message);
                self.update_bypass_job(id, |job| {
                    job.status = "error".to_string();
                    job.stage = "error".to_string();
                    job.message = message.clone();
                    job.error = Some(message);
                    job.finished_at = Some(now_seconds());
                });
            }
        }
    }
}

impl ControlBackend {
    fn update_transition(&self, action: &str, transaction: &str) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            if !self
                .tunnel_template
                .as_ref()
                .and_then(|args| args.probe_canary)
                .is_some_and(usable_update_canary)
            {
                return false;
            }
            let update = {
                let state = self.lock();
                if state.status.state != "active" || state.local_proxy.is_some() {
                    return false;
                }
                state
                    .tunnel
                    .as_ref()
                    .and_then(|tunnel| tunnel.update.clone())
            };
            update.is_some_and(|update| update.transition_for(action, transaction))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (action, transaction);
            false
        }
    }
}

impl ControlBackend {
    fn up_once(&self, request: UpRequest) -> Result<StatusResponse, DaemonError> {
        let busy = || {
            DaemonError::new(
                "EBUSY",
                "Connection change in progress",
                Some("Wait for it to finish or cancel the connection."),
                1,
            )
        };
        let admission = self.admission.try_lock().map_err(|_| busy())?;
        {
            let state = self.lock();
            ensure_cleanup_complete(&state)?;
            if state.status.state == "starting" {
                if request.wait == Some(false)
                    && (request.profile.is_none() || request.profile == state.status.profile)
                {
                    return Ok(self.status_snapshot(&state));
                }
                return Err(busy());
            }
        }
        let (auto_enabled, mode_string) = {
            let state = self.lock();
            (
                state.settings.connection.auto_recovery,
                state.settings.connection.mode.clone(),
            )
        };
        let opt_in = request.auto_recovery == Some(true)
            && request
                .recovery_chain
                .as_deref()
                .is_some_and(|chain| !chain.trim().is_empty());
        let mut prepared = self.prepare_up(&request)?;
        let direct_only = prepared.direct_only;
        let prepared_name = prepared.name.clone();
        let lifecycle = self.lifecycle_lock();
        if !direct_only {
            self.prepare_protected_switch(&mut prepared)?;
        }
        let (starting, attempt) = self.mark_starting(&prepared.name, direct_only)?;
        {
            let mut context = match self.recovery_context.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *context = (auto_enabled && opt_in).then(|| ActiveRecoveryContext {
                attempt,
                chain_id: request.recovery_chain.clone().unwrap_or_default(),
                profile: (!direct_only).then(|| prepared_name.clone()),
                enabled: auto_enabled,
                opt_in,
                mode: mode_string,
            });
        }
        drop(lifecycle);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        self.clear_reconnect_intent();
        drop(admission);
        if request.wait == Some(false) {
            let backend = self.clone();
            if std::thread::Builder::new()
                .spawn(move || {
                    let _ = backend.activate_prepared(prepared, attempt, false);
                })
                .is_err()
            {
                let _lifecycle = self.lifecycle_lock();
                let error = DaemonError::new("EIO", "Cannot start connection worker", None, 1);
                if self.lock().attempt == attempt {
                    return Err(self.fail_activation(
                        &prepared_name,
                        error,
                        "Cannot start connection worker".into(),
                        "up_failed",
                        direct_only,
                    ));
                }
                return Err(error);
            }
            return Ok(starting);
        }
        self.activate_prepared(prepared, attempt, false)
    }

    fn activate_prepared(
        &self,
        prepared: PreparedUp,
        attempt: u64,
        automatic_reconnect: bool,
    ) -> Result<StatusResponse, DaemonError> {
        match self.activate_prepared_inner(prepared, attempt, automatic_reconnect) {
            Ok(status) => {
                self.clear_recovery_context(attempt);
                let was_retrying = {
                    let mut engine = self.lock_recovery();
                    let was = engine
                        .latest_report()
                        .is_some_and(|report| report.outcome == RecoveryOutcome::Retrying);
                    engine.mark_recovered(now_seconds());
                    was
                };
                if was_retrying {
                    let mut state = self.lock();
                    push_event(
                        &mut state,
                        "recovery_succeeded",
                        "connection active after automatic recovery".to_string(),
                    );
                    push_log(
                        &mut state,
                        "info",
                        "auto recovery: connection active after automatic recovery".to_string(),
                    );
                    let _ = self.persist(&state);
                }
                Ok(status)
            }
            Err(error) => {
                let context = self.take_recovery_context(attempt);
                if self.lock().attempt != attempt || automatic_reconnect {
                    return Err(error);
                }
                if let Some(context) = context {
                    if context.enabled && context.opt_in {
                        if let Some(retry_request) =
                            self.try_recovery_after_failure(&context, &error)
                        {
                            return self.up_once(retry_request);
                        }
                    }
                }
                Err(error)
            }
        }
    }

    fn clear_recovery_context(&self, attempt: u64) {
        if let Ok(mut guard) = self.recovery_context.lock() {
            if guard
                .as_ref()
                .is_some_and(|context| context.attempt == attempt)
            {
                *guard = None;
            }
        }
    }

    fn take_recovery_context(&self, attempt: u64) -> Option<ActiveRecoveryContext> {
        let mut guard = match self.recovery_context.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard
            .as_ref()
            .is_some_and(|context| context.attempt == attempt)
        {
            guard.take()
        } else {
            None
        }
    }

    fn try_recovery_after_failure(
        &self,
        context: &ActiveRecoveryContext,
        error: &DaemonError,
    ) -> Option<UpRequest> {
        if matches!(
            error.code.as_str(),
            "ECANCELLED" | "EINVAL" | "ECONFIG" | "ENOENT" | "EBUSY"
        ) {
            return None;
        }
        let platform = current_platform();
        let mode = RecoveryMode::parse(&context.mode).unwrap_or(RecoveryMode::Tun);
        let socket = self
            .tunnel_template
            .as_ref()
            .map(|args| args.helper_socket.clone());
        let mut runner = HelperSocketRunner::new(socket);
        let now = now_seconds();
        let snapshot = probe_snapshot(platform, mode, &mut runner);
        let failure = FailureContext {
            platform,
            mode,
            trigger: RecoveryTrigger::FailedConnect,
            code: error.code.clone(),
            message: error.message.clone(),
            stage: None,
        };
        let result = {
            let mut engine = self.lock_recovery();
            engine.recover_failed_attempt(
                &failure,
                &snapshot,
                &mut runner,
                &context.chain_id,
                context.attempt,
                context.profile.as_deref(),
                now,
            )
        };
        let _ = write_recovery_report(&self.state_dir, &result.report);
        self.record_recovery_report(&result.report);
        if result.retry {
            Some(UpRequest {
                profile: context.profile.clone(),
                wait: Some(true),
                auto_recovery: Some(true),
                recovery_chain: Some(context.chain_id.clone()),
            })
        } else {
            None
        }
    }

    fn record_recovery_report(&self, report: &RecoveryReport) {
        let mut state = self.lock();
        let trigger = match report.trigger {
            RecoveryTrigger::FailedConnect => "failed_connect",
            RecoveryTrigger::StalledStartup => "stalled_startup",
            RecoveryTrigger::HostUnavailable => "host_unavailable",
        };
        push_event(
            &mut state,
            "recovery_started",
            format!("trigger={trigger} findings={}", report.findings.len()),
        );
        for finding in &report.findings {
            push_event(
                &mut state,
                "recovery_finding",
                format!(
                    "scenario={} risk={} action={}",
                    finding.scenario.as_str(),
                    recovery_risk_name(finding.risk),
                    finding.action
                ),
            );
        }
        for action in &report.actions {
            push_event(
                &mut state,
                "recovery_action",
                format!(
                    "scenario={} action={} status={}",
                    action.scenario.as_str(),
                    action.action,
                    recovery_action_status_name(action.status)
                ),
            );
        }
        if report
            .findings
            .iter()
            .any(|finding| finding.evidence.contains("(repeated failure)"))
        {
            push_event(
                &mut state,
                "recovery_escalated",
                "repeat failure escalated".to_string(),
            );
        }
        match report.outcome {
            RecoveryOutcome::NeedsConfirmation => {
                push_event(
                    &mut state,
                    "recovery_needs_confirmation",
                    format!("findings={}", report.pending_confirmations.len()),
                );
                push_log(
                    &mut state,
                    "warn",
                    format!("auto recovery: {}", report.summary),
                );
            }
            RecoveryOutcome::Failed | RecoveryOutcome::GuideOnly => {
                push_event(
                    &mut state,
                    "recovery_failed",
                    format!("outcome={}", recovery_outcome_name(report.outcome)),
                );
                push_log(
                    &mut state,
                    "warn",
                    format!("auto recovery: {}", report.summary),
                );
            }
            RecoveryOutcome::Retrying => {
                push_log(
                    &mut state,
                    "info",
                    format!("auto recovery: {}", report.summary),
                );
            }
            _ => {}
        }
        let _ = self.persist(&state);
    }
}

fn recovery_risk_name(risk: ordonnanz_control::recovery::RecoveryRisk) -> &'static str {
    use ordonnanz_control::recovery::RecoveryRisk;
    match risk {
        RecoveryRisk::AutoSafe => "auto_safe",
        RecoveryRisk::NeedsConfirmation => "needs_confirmation",
        RecoveryRisk::GuideOnly => "guide_only",
    }
}

fn recovery_outcome_name(outcome: RecoveryOutcome) -> &'static str {
    match outcome {
        RecoveryOutcome::Recovered => "recovered",
        RecoveryOutcome::Retrying => "retrying",
        RecoveryOutcome::Failed => "failed",
        RecoveryOutcome::NeedsConfirmation => "needs_confirmation",
        RecoveryOutcome::GuideOnly => "guide_only",
        RecoveryOutcome::Skipped => "skipped",
    }
}

fn recovery_action_status_name(
    status: ordonnanz_control::recovery::RecoveryActionStatus,
) -> &'static str {
    use ordonnanz_control::recovery::RecoveryActionStatus;
    match status {
        RecoveryActionStatus::Applied => "applied",
        RecoveryActionStatus::Skipped => "skipped",
        RecoveryActionStatus::Failed => "failed",
        RecoveryActionStatus::AwaitingConfirmation => "awaiting_confirmation",
    }
}

fn load_recovery_report(state_dir: &Path) -> Option<RecoveryReport> {
    let text = std::fs::read_to_string(state_dir.join(RECOVERY_REPORT_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_recovery_report(state_dir: &Path, report: &RecoveryReport) -> std::io::Result<()> {
    let path = state_dir.join(RECOVERY_REPORT_FILE);
    let temp = state_dir.join(format!("{RECOVERY_REPORT_FILE}.tmp"));
    let json = serde_json::to_vec_pretty(report).map_err(std::io::Error::other)?;
    std::fs::write(&temp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(temp, &path)
}

impl DaemonBackend for ControlBackend {
    fn live_update(&self, request: &ordonnanz_control::daemon::LiveUpdateRequest) -> bool {
        self.update_transition(&request.action, &request.transaction)
    }

    fn status(&self) -> Result<StatusResponse, DaemonError> {
        let state = self.lock();
        Ok(self.live_status(&state))
    }

    fn ne_session_mode(&self) -> bool {
        self.ne_ipc_available && self.lock().settings.connection.mode == "native"
    }

    #[cfg(target_os = "macos")]
    fn ne_attach(self: Arc<Self>) -> Result<StatusResponse, DaemonError> {
        if self.lock().settings.connection.mode != "native" {
            return Err(DaemonError::new(
                "EINVAL",
                "native macOS VPN mode is not enabled in settings",
                Some("open Permissions and run the native macOS VPN setup first"),
                64,
            ));
        }
        if self.lock().status.state == "active" {
            return self.status();
        }
        let Some(service) = self.ne_mach_service.clone() else {
            return Err(DaemonError::new(
                "ENOTSUP",
                "macOS Network Extension XPC service is not configured",
                Some("start ordonnanzd from the macOS desktop host"),
                4,
            ));
        };
        crate::ne_server::attach_xpc(service, Arc::clone(&self)).map_err(|message| {
            DaemonError::new(
                "ENE",
                message,
                Some("ensure the signed system extension is approved and running"),
                1,
            )
        })?;
        self.status()
    }

    fn up(&self, request: UpRequest) -> Result<StatusResponse, DaemonError> {
        self.up_once(request)
    }

    fn down(&self, request: DownRequest) -> Result<StatusResponse, DaemonError> {
        self.stop_connection(request)
    }

    fn recovery_status(&self) -> Result<RecoveryStatusResponse, DaemonError> {
        Ok(RecoveryStatusResponse {
            report: self.lock_recovery().latest_report().cloned(),
        })
    }

    fn recovery_preflight(
        &self,
        request: RecoveryPreflightRequest,
    ) -> Result<PreflightReport, DaemonError> {
        let settings_mode = self.lock().settings.connection.mode.clone();
        let mode = request
            .mode
            .or_else(|| RecoveryMode::parse(&settings_mode))
            .unwrap_or(RecoveryMode::Tun);
        let socket = self
            .tunnel_template
            .as_ref()
            .map(|args| args.helper_socket.clone());
        let mut runner = HelperSocketRunner::new(socket);
        let snapshot = probe_snapshot(current_platform(), mode, &mut runner);
        Ok(evaluate_preflight(&snapshot))
    }

    fn recovery_diagnose(
        &self,
        request: RecoveryPreflightRequest,
    ) -> Result<PreflightReport, DaemonError> {
        self.recovery_preflight(request)
    }

    fn recovery_confirm(
        &self,
        request: RecoveryConfirmRequest,
    ) -> Result<RecoveryReport, DaemonError> {
        let now = now_seconds();
        let finding = self
            .lock_recovery()
            .confirm_finding(&request.token, request.scenario, now)
            .map_err(|_| {
                DaemonError::invalid(
                    "confirmation token is invalid, expired or does not match this finding",
                )
            })?;
        let socket = self
            .tunnel_template
            .as_ref()
            .map(|args| args.helper_socket.clone());
        let mut runner = HelperSocketRunner::new(socket);
        let result = apply_confirmed_repair(&finding, &mut runner);
        let report = self.lock_recovery().finish_confirmation(
            request.scenario,
            &finding.action,
            result,
            now,
        );
        let _ = write_recovery_report(&self.state_dir, &report);
        self.record_recovery_report(&report);
        if report.outcome == RecoveryOutcome::Retrying
            && let Some(profile) = report.profile.clone()
        {
            let backend = self.clone();
            let _ = std::thread::Builder::new()
                .name("ordonnanz-recovery-retry".to_string())
                .spawn(move || {
                    let _ = backend.up(UpRequest {
                        profile: Some(profile),
                        wait: Some(false),
                        auto_recovery: Some(false),
                        recovery_chain: None,
                    });
                });
        }
        Ok(report)
    }

    fn apply(&self, request: ApplyRequest) -> Result<ApplyResponse, DaemonError> {
        self.apply_configuration(request, true)
    }

    fn profiles(&self) -> Result<Vec<ProfileView>, DaemonError> {
        let files = profile_files(&self.profiles_dir)?;
        let state = self.lock();
        let active = state.status.profile.clone();
        let mut views = Vec::with_capacity(files.len());
        let mut file_names = BTreeSet::new();
        for (name, path) in files {
            file_names.insert(name.clone());
            let group = local_profile_group(&state, &name).to_string();
            let view = match load_profile(&path, None) {
                Ok(profile) => ProfileView {
                    name: name.clone(),
                    path: path.display().to_string(),
                    group,
                    active: active.as_deref() == Some(name.as_str()),
                    valid: true,
                    outbound: Some(profile.route_target().to_string()),
                    error: None,
                },
                Err(error) => ProfileView {
                    name: name.clone(),
                    path: path.display().to_string(),
                    group,
                    active: active.as_deref() == Some(name.as_str()),
                    valid: false,
                    outbound: None,
                    error: Some(redact(&format!("{error:#}"))),
                },
            };
            views.push(view);
        }
        for profile in state.profiles.profiles() {
            if !matches!(profile.origin, ProfileOrigin::Subscription { .. })
                || file_names.contains(&profile.id)
            {
                continue;
            }
            let Some(group) = owning_subscription_group(&state, &profile.id) else {
                continue;
            };
            let active = active.as_deref() == Some(profile.id.as_str());
            views.push(subscription_profile_view(
                &self.state_dir,
                &group.name,
                profile,
                active,
            ));
        }
        views.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(views)
    }

    fn profile_groups(&self) -> Result<ProfileGroupsResponse, DaemonError> {
        let mut state = self.lock();
        let timestamp = rfc3339(now_seconds());
        sync_profile_store(&mut state.profiles, &self.profiles_dir, &timestamp)?;
        let response = profile_groups_response(&state, &profile_files(&self.profiles_dir)?);
        self.persist(&state)?;
        Ok(response)
    }

    fn create_profile_group(
        &self,
        request: ProfileGroupRequest,
    ) -> Result<ProfileGroupsResponse, DaemonError> {
        let name = normalize_group_name(&request.name)?;
        let mut state = self.lock();
        require_local_group(&state, &name)?;
        if !state.profile_groups.iter().any(|group| group == &name) {
            state.profile_groups.push(name.clone());
            state.profile_groups.sort();
            push_log(
                &mut state,
                "info",
                format!("profile group `{name}` created"),
            );
            push_event(&mut state, "group", format!("created group={name}"));
            self.persist(&state)?;
        }
        Ok(profile_groups_response(
            &state,
            &profile_files(&self.profiles_dir)?,
        ))
    }

    fn assign_profile_group(
        &self,
        profile: &str,
        request: ProfileGroupRequest,
    ) -> Result<ProfileView, DaemonError> {
        let group = normalize_group_name(&request.name)?;
        let files = profile_files(&self.profiles_dir)?;
        let mut state = self.lock();
        let timestamp = rfc3339(now_seconds());
        sync_profile_store(&mut state.profiles, &self.profiles_dir, &timestamp)?;
        require_local_group(&state, &group)?;
        if owning_subscription_group(&state, profile).is_some() {
            return Err(DaemonError::invalid(
                "subscription profiles can be copied to local groups",
            ));
        }
        let path = files
            .into_iter()
            .find_map(|(candidate, path)| (candidate == profile).then_some(path))
            .ok_or_else(|| DaemonError::not_found(format!("profile `{profile}` does not exist")))?;
        let previous_group = state
            .local_profile_groups
            .insert(profile.to_string(), group.clone());
        let added_group = !state.profile_groups.contains(&group);
        if added_group {
            state.profile_groups.push(group.clone());
            state.profile_groups.sort();
        }
        if let Err(error) = self.persist_profile_change(
            &mut state,
            format!("profile `{profile}` assigned to group `{group}`"),
            "group",
            format!("profile={profile} group={group}"),
        ) {
            state.local_profile_groups.remove(profile);
            if let Some(previous_group) = previous_group {
                state
                    .local_profile_groups
                    .insert(profile.to_string(), previous_group);
            }
            if added_group {
                state.profile_groups.retain(|name| name != &group);
            }
            return Err(error);
        }
        let active = state.status.profile.as_deref() == Some(profile);
        drop(state);
        let view = match load_profile(&path, None) {
            Ok(loaded) => ProfileView {
                name: profile.to_string(),
                path: path.display().to_string(),
                group,
                active,
                valid: true,
                outbound: Some(loaded.route_target().to_string()),
                error: None,
            },
            Err(error) => ProfileView {
                name: profile.to_string(),
                path: path.display().to_string(),
                group,
                active,
                valid: false,
                outbound: None,
                error: Some(redact(&format!("{error:#}"))),
            },
        };
        Ok(view)
    }

    fn import_profile(&self, request: ImportRequest) -> Result<ImportResponse, DaemonError> {
        let source = request.source.trim();
        if source.is_empty() {
            return Err(DaemonError::invalid("import source is empty"));
        }
        let trimmed = source.trim_start();
        let is_link = !trimmed.starts_with('{') && trimmed.contains("://");
        let (rendered, tag, diagnostics, losses) = if is_link {
            let outcome = import_share_link(trimmed).map_err(|error| {
                DaemonError::config(format!(
                    "share link import failed: {}",
                    redact(&error.to_string())
                ))
            })?;
            let rendered = serde_json::to_string_pretty(&outcome.config).map_err(|error| {
                DaemonError::new("EIO", format!("cannot encode profile: {error}"), None, 1)
            })?;
            (
                rendered,
                Some(outcome.tag),
                Vec::new(),
                loss_views(&outcome.losses),
            )
        } else {
            let checked = check_str(source);
            let diagnostics = diagnostic_views(&checked.diagnostics);
            if checked.has_errors() {
                return Ok(ImportResponse {
                    valid: false,
                    name: None,
                    path: None,
                    tag: None,
                    diagnostics,
                    losses: Vec::new(),
                });
            }
            let validated = checked
                .config
                .ok_or_else(|| DaemonError::config("configuration could not be validated"))?;
            let config = validated.config();
            let tag = selected_config_tag(config);
            let rendered = serde_json::to_string_pretty(config).map_err(|error| {
                DaemonError::new("EIO", format!("cannot encode profile: {error}"), None, 1)
            })?;
            (rendered, tag, diagnostics, Vec::new())
        };
        let raw_name = request
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .or(tag.as_deref())
            .unwrap_or("profile");
        let name = sanitize_profile_name(raw_name);
        let group = normalize_group_name(request.group.as_deref().unwrap_or("local"))?;
        let mut state = self.lock();
        require_local_group(&state, &group)?;
        if group != "local" && !state.profile_groups.contains(&group) {
            return Err(DaemonError::not_found(
                "local destination group does not exist",
            ));
        }
        if owning_subscription_group(&state, &name).is_some() {
            return Err(DaemonError::new(
                "ECONFLICT",
                format!("profile `{name}` already exists"),
                Some("choose a different profile name"),
                1,
            ));
        }
        if !self.profiles_dir.exists() {
            std::fs::create_dir_all(&self.profiles_dir).map_err(|error| {
                DaemonError::new(
                    "EIO",
                    format!(
                        "cannot create profiles directory {}: {error}",
                        self.profiles_dir.display()
                    ),
                    None,
                    1,
                )
            })?;
        }
        let path = self.profiles_dir.join(format!("{name}.ordn"));
        let mut file = match crate::fs_secure::create_private_file(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(DaemonError::new(
                    "ECONFLICT",
                    format!("profile `{name}` already exists"),
                    Some("choose a different profile name or delete the existing profile first"),
                    1,
                ));
            }
            Err(error) => {
                return Err(DaemonError::new(
                    "EIO",
                    format!("cannot create profile `{name}`: {error}"),
                    None,
                    1,
                ));
            }
        };
        let mut content = rendered;
        content.push('\n');
        if let Err(error) = file.write_all(content.as_bytes()) {
            let _ = std::fs::remove_file(&path);
            return Err(DaemonError::new(
                "EIO",
                format!("cannot write profile `{name}`: {error}"),
                None,
                1,
            ));
        }
        drop(file);
        let timestamp = rfc3339(now_seconds());
        let previous_profiles = state.profiles.clone();
        let previous_group = state.local_profile_groups.insert(name.clone(), group);
        let store_result = sync_profile_store(&mut state.profiles, &self.profiles_dir, &timestamp)
            .and_then(|()| {
                self.persist_profile_change(
                    &mut state,
                    format!("profile `{name}` imported"),
                    "import",
                    format!("profile={name}"),
                )
            });
        if let Err(error) = store_result {
            state.profiles = previous_profiles;
            state.local_profile_groups.remove(&name);
            if let Some(previous_group) = previous_group {
                state.local_profile_groups.insert(name, previous_group);
            }
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        Ok(ImportResponse {
            valid: true,
            name: Some(name),
            path: Some(path.display().to_string()),
            tag,
            diagnostics,
            losses,
        })
    }

    fn preview_profile_link(
        &self,
        request: CheckRequest,
    ) -> Result<ProfileLinkPreview, DaemonError> {
        let outcome = import_share_link(request.source.trim()).map_err(|error| {
            DaemonError::config(format!(
                "share link import failed: {}",
                redact(&error.to_string())
            ))
        })?;
        let source = serde_json::to_string_pretty(&outcome.config)
            .map_err(|_| DaemonError::config("cannot encode the profile draft"))?;
        Ok(ProfileLinkPreview {
            name: outcome.tag,
            source,
            losses: loss_views(&outcome.losses),
        })
    }

    fn delete_profile(&self, name: &str) -> Result<(), DaemonError> {
        let mut state = self.lock();
        if owning_subscription_group(&state, name).is_some() {
            return Err(DaemonError::invalid(
                "subscription profiles are managed by their link",
            ));
        }
        if state.status.profile.as_deref() == Some(name)
            && matches!(
                state.status.state.as_str(),
                "active" | "starting" | "stopping"
            )
        {
            return Err(DaemonError::invalid(
                "disconnect this profile before deleting it",
            ));
        }
        let path = profile_files(&self.profiles_dir)?
            .into_iter()
            .find_map(|(candidate, path)| (candidate == name).then_some(path))
            .ok_or_else(|| DaemonError::not_found("profile does not exist"))?;
        let staged = path.with_extension("ordn.deleted");
        if staged.exists() {
            return Err(DaemonError::config(
                "a previous profile deletion needs recovery",
            ));
        }
        let mut next_profiles = state.profiles.clone();
        if next_profiles.get(name).is_some() {
            next_profiles.remove(name).map_err(|_| {
                DaemonError::config("the profile is active or referenced by another profile")
            })?;
        }
        std::fs::rename(&path, &staged)
            .map_err(|_| DaemonError::config("cannot stage profile deletion"))?;
        let previous_profiles = std::mem::replace(&mut state.profiles, next_profiles);
        let previous_group = state.local_profile_groups.remove(name);
        let previous_last = state.status.last_profile.clone();
        if state.status.last_profile.as_deref() == Some(name) {
            state.status.last_profile = None;
        }
        if let Err(error) = self.persist_profile_change(
            &mut state,
            format!("profile `{name}` deleted"),
            "profile",
            format!("deleted name={name}"),
        ) {
            state.profiles = previous_profiles;
            state.status.last_profile = previous_last;
            if let Some(group) = previous_group {
                state.local_profile_groups.insert(name.to_string(), group);
            }
            std::fs::rename(&staged, &path).map_err(|_| {
                DaemonError::config("cannot restore the staged profile after a failed deletion")
            })?;
            return Err(error);
        }
        std::fs::remove_file(&staged).map_err(|_| {
            DaemonError::config(
                "profile was removed from the list but its staged file could not be deleted",
            )
        })?;
        Ok(())
    }

    fn check_profile_source(&self, request: CheckRequest) -> Result<CheckResponse, DaemonError> {
        let checked = check_str(&request.source);
        Ok(CheckResponse {
            valid: !checked.has_errors(),
            diagnostics: diagnostic_views(&checked.diagnostics),
        })
    }

    fn update_profile(
        &self,
        name: &str,
        request: UpdateProfileRequest,
    ) -> Result<ImportResponse, DaemonError> {
        let mut state = self.lock();
        let files = profile_files(&self.profiles_dir)?;
        let path = files
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, path)| path.clone())
            .ok_or_else(|| DaemonError::not_found(format!("profile `{name}` does not exist")))?;
        let checked = check_str(&request.source);
        let diagnostics = diagnostic_views(&checked.diagnostics);
        if checked.has_errors() {
            return Ok(ImportResponse {
                valid: false,
                name: None,
                path: None,
                tag: None,
                diagnostics,
                losses: Vec::new(),
            });
        }
        let validated = checked
            .config
            .ok_or_else(|| DaemonError::config("configuration could not be validated"))?;
        let config = validated.config();
        let tag = selected_config_tag(config);
        let mut rendered = serde_json::to_string_pretty(config).map_err(|error| {
            DaemonError::new("EIO", format!("cannot encode profile: {error}"), None, 1)
        })?;
        rendered.push('\n');
        let temporary = self.profiles_dir.join(format!("{name}.ordn.tmp"));
        let _ = std::fs::remove_file(&temporary);
        let mut file = crate::fs_secure::create_private_file(&temporary).map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot stage profile `{name}`: {error}"),
                None,
                1,
            )
        })?;
        if let Err(error) = file.write_all(rendered.as_bytes()) {
            let _ = std::fs::remove_file(&temporary);
            return Err(DaemonError::new(
                "EIO",
                format!("cannot write profile `{name}`: {error}"),
                None,
                1,
            ));
        }
        drop(file);
        if let Err(error) = std::fs::rename(&temporary, &path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(DaemonError::new(
                "EIO",
                format!("cannot replace profile `{name}`: {error}"),
                None,
                1,
            ));
        }
        let timestamp = rfc3339(now_seconds());
        sync_profile_store(&mut state.profiles, &self.profiles_dir, &timestamp)?;
        push_log(&mut state, "info", format!("profile `{name}` updated"));
        push_event(&mut state, "profile", format!("updated name={name}"));
        self.persist(&state)?;
        Ok(ImportResponse {
            valid: true,
            name: Some(name.to_string()),
            path: Some(path.display().to_string()),
            tag,
            diagnostics,
            losses: Vec::new(),
        })
    }

    fn format_profile_source(
        &self,
        request: FormatProfileRequest,
    ) -> Result<FormatProfileResponse, DaemonError> {
        let formatted = format_source(&request.source).map_err(|error| {
            DaemonError::invalid(format!(
                "cannot format JSONC: {}",
                redact(&error.to_string())
            ))
        })?;
        let changed = formatted != request.source;
        Ok(FormatProfileResponse { formatted, changed })
    }

    fn export_profile(&self, name: &str, format: &str) -> Result<ExportResponse, DaemonError> {
        if !matches!(format, "link" | "config") {
            return Err(DaemonError::invalid("`format` must be link or config"));
        }
        let files = profile_files(&self.profiles_dir)?;
        let path = if let Some(path) = files
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, path)| path.clone())
        {
            path
        } else {
            let mut state = self.lock();
            let timestamp = rfc3339(now_seconds());
            sync_profile_store(&mut state.profiles, &self.profiles_dir, &timestamp)?;
            subscription_profile_path_for_state(&state, &self.state_dir, name)
                .ok_or_else(|| DaemonError::not_found(format!("profile `{name}` does not exist")))?
        };
        let raw = std::fs::read_to_string(&path).map_err(|error| {
            DaemonError::new(
                "EIO",
                format!("cannot read profile `{name}`: {error}"),
                None,
                1,
            )
        })?;
        let content = if format == "config" {
            raw
        } else {
            let checked = check_str(&raw);
            let validated = checked.config.ok_or_else(|| {
                DaemonError::config(format!("profile `{name}` does not validate"))
            })?;
            let config = validated.config();
            let tag = selected_config_tag(config).ok_or_else(|| {
                DaemonError::config(format!("profile `{name}` has no outbound to export"))
            })?;
            export_share_link(config, &tag).map_err(|error| {
                DaemonError::config(format!(
                    "cannot export profile `{name}`: {}",
                    redact(&error.to_string())
                ))
            })?
        };
        Ok(ExportResponse {
            name: name.to_string(),
            format: format.to_string(),
            content,
        })
    }

    fn subscriptions(&self) -> Result<SubscriptionListResponse, DaemonError> {
        let state = self.lock();
        Ok(subscription_list(&state))
    }

    fn create_subscription(
        &self,
        request: CreateSubscriptionRequest,
    ) -> Result<SubscriptionView, DaemonError> {
        let name = validate_subscription_name(&request.name)?;
        let url = validate_subscription_url(&request.url)?;
        let interval_secs = validate_subscription_interval(
            request
                .interval_secs
                .unwrap_or(DEFAULT_SUBSCRIPTION_INTERVAL),
        )?;
        let filters = validate_subscription_filters(request.filters)?;
        let url_hash = subscription_url_hash(&url);
        let mut state = self.lock();
        if name == "local" || state.profile_groups.contains(&name) {
            return Err(DaemonError::invalid(
                "choose a name that is separate from local groups",
            ));
        }
        if state.subscriptions.iter().any(|meta| meta.name == name)
            || state
                .subscription_groups
                .iter()
                .any(|group| group.name == name)
        {
            return Err(DaemonError::new(
                "ECONFLICT",
                format!("subscription `{name}` already exists"),
                None,
                1,
            ));
        }
        let meta = SubscriptionMeta {
            name: name.clone(),
            url,
            interval_secs,
            enabled: request.enabled.unwrap_or(true),
            allow_private: request.allow_private.unwrap_or(false),
            filters,
            status: "never_updated".to_string(),
            last_checked_at: None,
            last_revision: 0,
            last_error: None,
            created_at: now_seconds(),
        };
        state.subscriptions.push(meta.clone());
        state
            .subscription_groups
            .push(SubscriptionGroup::new(name.clone(), url_hash));
        if !state.profile_groups.iter().any(|group| group == &name) {
            state.profile_groups.push(name.clone());
            state.profile_groups.sort();
        }
        push_log(&mut state, "info", format!("subscription `{name}` added"));
        push_event(&mut state, "subscription", format!("added name={name}"));
        let group = state
            .subscription_groups
            .iter()
            .find(|group| group.name == name)
            .cloned()
            .ok_or_else(|| DaemonError::new("EIO", "subscription group missing", None, 1))?;
        let view = subscription_view(&group, Some(&meta));
        self.persist(&state)?;
        Ok(view)
    }

    fn update_subscription(
        &self,
        name: &str,
        request: UpdateSubscriptionRequest,
    ) -> Result<SubscriptionView, DaemonError> {
        let mut state = self.lock();
        let meta_idx = state
            .subscriptions
            .iter()
            .position(|meta| meta.name == name)
            .ok_or_else(|| {
                DaemonError::not_found(format!("subscription `{name}` does not exist"))
            })?;
        let group_idx = state
            .subscription_groups
            .iter()
            .position(|group| group.name == name)
            .ok_or_else(|| {
                DaemonError::not_found(format!("subscription `{name}` does not exist"))
            })?;
        let mut meta = state.subscriptions[meta_idx].clone();
        if let Some(interval_secs) = request.interval_secs {
            meta.interval_secs = validate_subscription_interval(interval_secs)?;
        }
        if let Some(enabled) = request.enabled {
            meta.enabled = enabled;
        }
        if let Some(allow_private) = request.allow_private {
            meta.allow_private = allow_private;
        }
        if let Some(filters) = request.filters {
            meta.filters = validate_subscription_filters(filters)?;
        }
        if let Some(raw_url) = request.url {
            let url = validate_subscription_url(&raw_url)?;
            let hash = subscription_url_hash(&url);
            let old_profiles: Vec<Profile> = state.subscription_groups[group_idx].profiles.clone();
            let old_ids: Vec<String> = old_profiles
                .iter()
                .map(|profile| profile.id.clone())
                .collect();
            sync_subscription_profiles(&mut state, &self.state_dir, name, &[], &old_ids);
            let group = &mut state.subscription_groups[group_idx];
            group.url_hash = hash;
            group.etag = None;
            group.profiles.clear();
            meta.url = url;
            meta.status = "never_updated".to_string();
            meta.last_checked_at = None;
            meta.last_revision = 0;
            meta.last_error = None;
            meta.created_at = now_seconds();
        }
        state.subscriptions[meta_idx] = meta;
        push_log(&mut state, "info", format!("subscription `{name}` updated"));
        push_event(&mut state, "subscription", format!("settings name={name}"));
        let group = state.subscription_groups[group_idx].clone();
        let meta = state.subscriptions[meta_idx].clone();
        let view = subscription_view(&group, Some(&meta));
        self.persist(&state)?;
        Ok(view)
    }

    fn delete_subscription(&self, name: &str) -> Result<SubscriptionListResponse, DaemonError> {
        let mut state = self.lock();
        let group_idx = state
            .subscription_groups
            .iter()
            .position(|group| group.name == name)
            .ok_or_else(|| {
                DaemonError::not_found(format!("subscription `{name}` does not exist"))
            })?;
        let old_ids: Vec<String> = state.subscription_groups[group_idx]
            .profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect();
        sync_subscription_profiles(&mut state, &self.state_dir, name, &[], &old_ids);
        remove_subscription_configs(&self.state_dir, name);
        state.subscription_groups.remove(group_idx);
        state.subscriptions.retain(|meta| meta.name != name);
        state.subscription_cancels.remove(name);
        if !state
            .profiles
            .profiles()
            .any(|profile| profile.group == name)
        {
            state.profile_groups.retain(|group| group != name);
        }
        push_log(&mut state, "info", format!("subscription `{name}` deleted"));
        push_event(&mut state, "subscription", format!("deleted name={name}"));
        let response = subscription_list(&state);
        self.persist(&state)?;
        Ok(response)
    }

    fn reveal_subscription_url(
        &self,
        name: &str,
    ) -> Result<ordonnanz_control::daemon::SubscriptionUrlRevealResponse, DaemonError> {
        let state = self.lock();
        let meta = state
            .subscriptions
            .iter()
            .find(|meta| meta.name == name)
            .ok_or_else(|| {
                DaemonError::not_found(format!("subscription `{name}` does not exist"))
            })?;
        if meta.url.is_empty() {
            return Err(DaemonError::invalid(format!(
                "subscription `{name}` has no URL configured"
            )));
        }
        Ok(ordonnanz_control::daemon::SubscriptionUrlRevealResponse {
            name: meta.name.clone(),
            url: meta.url.clone(),
        })
    }

    fn update_subscription_now(
        &self,
        name: &str,
    ) -> Result<SubscriptionUpdateResponse, DaemonError> {
        let cancel = Arc::new(AtomicBool::new(false));
        let (meta, etag, policy) = {
            let mut state = self.lock();
            let meta = state
                .subscriptions
                .iter()
                .find(|meta| meta.name == name)
                .cloned()
                .ok_or_else(|| {
                    DaemonError::not_found(format!("subscription `{name}` does not exist"))
                })?;
            if meta.url.is_empty() {
                return Err(DaemonError::invalid(format!(
                    "subscription `{name}` has no URL configured"
                )));
            }
            if state.subscription_cancels.contains_key(name) {
                return Err(DaemonError::new(
                    "ECONFLICT",
                    format!("subscription `{name}` is already updating"),
                    None,
                    1,
                ));
            }
            let group = state
                .subscription_groups
                .iter()
                .find(|group| group.name == name)
                .ok_or_else(|| {
                    DaemonError::not_found(format!("subscription `{name}` does not exist"))
                })?;
            let etag = group.etag.clone();
            state
                .subscription_cancels
                .insert(name.to_string(), cancel.clone());
            let policy = crate::http_security::FetchPolicy {
                allow_private: meta.allow_private,
                require_hybrid: state.requires_hybrid_key_exchange(),
            };
            (meta, etag, policy)
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| {
                DaemonError::new(
                    "EIO",
                    format!("cannot start subscription runtime: {error}"),
                    None,
                    1,
                )
            })?;
        let outcome = runtime.block_on(fetch_subscription_feed(
            &meta.url,
            etag.as_deref(),
            policy,
            cancel,
            SUBSCRIPTION_TIMEOUT,
        ));
        let mut state = self.lock();
        state.subscription_cancels.remove(name);
        let now = now_seconds();
        let meta_idx = state
            .subscriptions
            .iter()
            .position(|candidate| candidate.name == name)
            .ok_or_else(|| {
                DaemonError::not_found(format!("subscription `{name}` does not exist"))
            })?;
        let group_idx = state
            .subscription_groups
            .iter()
            .position(|group| group.name == name)
            .ok_or_else(|| {
                DaemonError::not_found(format!("subscription `{name}` does not exist"))
            })?;
        let previous_ids: Vec<String> = state.subscription_groups[group_idx]
            .profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect();
        match outcome {
            Ok(FetchOutcome::Cancelled) => {
                let meta = &mut state.subscriptions[meta_idx];
                meta.status = "cancelled".to_string();
                meta.last_checked_at = Some(now);
                meta.last_error = None;
                push_log(
                    &mut state,
                    "info",
                    format!("subscription `{name}` update cancelled"),
                );
                let subscription = subscription_view(
                    &state.subscription_groups[group_idx],
                    Some(&state.subscriptions[meta_idx]),
                );
                self.persist(&state)?;
                Ok(SubscriptionUpdateResponse {
                    subscription,
                    changed: false,
                    added: Vec::new(),
                    updated: Vec::new(),
                    removed: Vec::new(),
                    unchanged: previous_ids,
                })
            }
            Ok(FetchOutcome::NotModified) => {
                let meta = &mut state.subscriptions[meta_idx];
                meta.status = "unchanged".to_string();
                meta.last_checked_at = Some(now);
                meta.last_error = None;
                push_log(
                    &mut state,
                    "info",
                    format!("subscription `{name}` not modified"),
                );
                let subscription = subscription_view(
                    &state.subscription_groups[group_idx],
                    Some(&state.subscriptions[meta_idx]),
                );
                self.persist(&state)?;
                Ok(SubscriptionUpdateResponse {
                    subscription,
                    changed: false,
                    added: Vec::new(),
                    updated: Vec::new(),
                    removed: Vec::new(),
                    unchanged: previous_ids,
                })
            }
            Ok(FetchOutcome::Updated { etag, body }) => {
                let current_ids: BTreeSet<String> = state
                    .subscription_groups
                    .iter()
                    .find(|group| group.name == name)
                    .map(|group| {
                        group
                            .profiles
                            .iter()
                            .map(|profile| profile.id.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                let mut reserved_ids: BTreeSet<String> = state
                    .profiles
                    .profiles()
                    .map(|profile| profile.id.clone())
                    .filter(|id| !current_ids.contains(id))
                    .collect();
                if let Ok(files) = profile_files(&self.profiles_dir) {
                    reserved_ids.extend(files.into_iter().map(|(file_name, _)| file_name));
                }
                let normalized_body = normalize_subscription_body(&body, &reserved_ids)
                    .map_err(|error| redact(&error.to_string()));
                let filters = state.subscriptions[meta_idx].filters.clone();
                let filtered_body = normalized_body.and_then(|body| {
                    if filters_empty(&filters) {
                        Ok(body)
                    } else {
                        parse_feed(&body)
                            .map_err(|error| redact(&error.to_string()))
                            .and_then(|profiles| {
                                let filtered = filter_subscription_profiles(profiles, &filters);
                                serde_json::to_string(&serde_json::json!({ "profiles": filtered }))
                                    .map_err(|error| redact(&error.to_string()))
                            })
                    }
                });
                let filtered_body = match filtered_body {
                    Ok(filtered) => filtered,
                    Err(error) => {
                        let meta = &mut state.subscriptions[meta_idx];
                        meta.status = "error".to_string();
                        meta.last_checked_at = Some(now);
                        meta.last_error = Some(error.clone());
                        push_log(
                            &mut state,
                            "warn",
                            format!("subscription `{name}` update rejected: {error}"),
                        );
                        push_event(&mut state, "subscription", format!("error name={name}"));
                        let subscription = subscription_view(
                            &state.subscription_groups[group_idx],
                            Some(&state.subscriptions[meta_idx]),
                        );
                        self.persist(&state)?;
                        return Ok(SubscriptionUpdateResponse {
                            subscription,
                            changed: false,
                            added: Vec::new(),
                            updated: Vec::new(),
                            removed: Vec::new(),
                            unchanged: previous_ids,
                        });
                    }
                };
                let provider = SingleReplyProvider {
                    reply: ProviderReply::Updated {
                        etag,
                        body: filtered_body,
                    },
                };
                let report_result = {
                    let group = &mut state.subscription_groups[group_idx];
                    group.update(&provider)
                };
                match report_result {
                    Ok(report) => {
                        let profiles = state.subscription_groups[group_idx].profiles.clone();
                        sync_subscription_profiles(
                            &mut state,
                            &self.state_dir,
                            name,
                            &profiles,
                            &report.removed,
                        );
                        let changed = report.changed;
                        let meta = &mut state.subscriptions[meta_idx];
                        meta.status = if changed { "updated" } else { "unchanged" }.to_string();
                        if changed {
                            meta.last_revision = meta.last_revision.saturating_add(1);
                        }
                        meta.last_checked_at = Some(now);
                        meta.last_error = None;
                        push_log(
                            &mut state,
                            "info",
                            format!(
                                "subscription `{name}` updated ({} added, {} updated, {} removed)",
                                report.added.len(),
                                report.updated.len(),
                                report.removed.len()
                            ),
                        );
                        push_event(
                            &mut state,
                            "subscription",
                            format!("updated name={name} changed={changed}"),
                        );
                        let subscription = subscription_view(
                            &state.subscription_groups[group_idx],
                            Some(&state.subscriptions[meta_idx]),
                        );
                        self.persist(&state)?;
                        Ok(SubscriptionUpdateResponse {
                            subscription,
                            changed,
                            added: report.added,
                            updated: report.updated,
                            removed: report.removed,
                            unchanged: report.unchanged,
                        })
                    }
                    Err(error) => {
                        let message = redact(&error.to_string());
                        let meta = &mut state.subscriptions[meta_idx];
                        meta.status = "error".to_string();
                        meta.last_checked_at = Some(now);
                        meta.last_error = Some(message.clone());
                        push_log(
                            &mut state,
                            "warn",
                            format!("subscription `{name}` update rejected: {message}"),
                        );
                        push_event(&mut state, "subscription", format!("error name={name}"));
                        let subscription = subscription_view(
                            &state.subscription_groups[group_idx],
                            Some(&state.subscriptions[meta_idx]),
                        );
                        self.persist(&state)?;
                        Ok(SubscriptionUpdateResponse {
                            subscription,
                            changed: false,
                            added: Vec::new(),
                            updated: Vec::new(),
                            removed: Vec::new(),
                            unchanged: previous_ids,
                        })
                    }
                }
            }
            Err(error) => {
                let meta = &mut state.subscriptions[meta_idx];
                meta.status = "error".to_string();
                meta.last_checked_at = Some(now);
                meta.last_error = Some(error.clone());
                push_log(
                    &mut state,
                    "warn",
                    format!("subscription `{name}` update failed: {error}"),
                );
                push_event(&mut state, "subscription", format!("error name={name}"));
                let subscription = subscription_view(
                    &state.subscription_groups[group_idx],
                    Some(&state.subscriptions[meta_idx]),
                );
                self.persist(&state)?;
                Ok(SubscriptionUpdateResponse {
                    subscription,
                    changed: false,
                    added: Vec::new(),
                    updated: Vec::new(),
                    removed: Vec::new(),
                    unchanged: previous_ids,
                })
            }
        }
    }

    fn cancel_subscription_update(
        &self,
        name: &str,
    ) -> Result<SubscriptionCancelResponse, DaemonError> {
        let state = self.lock();
        if !state.subscriptions.iter().any(|meta| meta.name == name)
            && !state
                .subscription_groups
                .iter()
                .any(|group| group.name == name)
        {
            return Err(DaemonError::not_found(format!(
                "subscription `{name}` does not exist"
            )));
        }
        let cancelled = if let Some(flag) = state.subscription_cancels.get(name) {
            flag.store(true, Ordering::SeqCst);
            true
        } else {
            false
        };
        Ok(SubscriptionCancelResponse { cancelled })
    }

    fn settings(&self) -> Result<SettingsResponse, DaemonError> {
        let state = self.lock();
        Ok(settings_response(
            &state.settings,
            self.ne_ipc_available,
            self.tunnel_template.is_some(),
            state.profiles.profiles().count(),
        ))
    }

    fn update_settings(
        &self,
        mut settings: SettingsDocument,
    ) -> Result<SettingsResponse, DaemonError> {
        settings.shortcuts.migrate_legacy_sidebar();
        validate_settings(&settings)?;
        self.validate_native_mode_available(&settings)?;
        let _lifecycle = self.lifecycle_lock();
        let mut state = self.lock();
        ensure_cleanup_complete(&state)?;
        let previous = state.settings.clone();
        if state.status.state == "active"
            && mode_change_requires_disconnect(&previous.connection.mode, &settings.connection.mode)
        {
            return Err(DaemonError::new(
                "EINVAL",
                "disconnect before changing tunnel or optimizer participation; proxy-only mode changes apply while connected",
                Some("disconnect first, then change the connection mode"),
                64,
            ));
        }
        let dismissed = previous
            .security
            .as_ref()
            .map(|settings| settings.dismissed_tips.clone())
            .unwrap_or_default();
        if let Some(security) = &mut settings.security {
            security.dismissed_tips = dismissed;
        } else {
            settings.security = previous.security.clone();
        }
        self.validate_network_guard_change(&state, &settings)?;
        state.settings = settings;
        let manage_local_proxy =
            !(self.ne_ipc_available && state.settings.connection.mode == "native");
        sync_proxy_after_settings_change(
            &mut state,
            &previous,
            ProxySyncContext {
                manage_os_proxy: self.manage_os_proxy,
                manage_local_proxy,
                state_dir: &self.state_dir,
            },
            Some(self.routing_logs.sink()),
            self.traffic.sink(),
            Some(self.traffic.connection_sink()),
            Some(Arc::clone(&self.traces)),
        )?;
        push_log(&mut state, "info", "settings updated");
        push_event(&mut state, "settings", "updated");
        let response = settings_response(
            &state.settings,
            self.ne_ipc_available,
            self.tunnel_template.is_some(),
            state.profiles.profiles().count(),
        );
        self.persist_settings_update(&mut state, &previous)?;
        Ok(response)
    }

    fn update_security_tip(
        &self,
        update: SecurityTipUpdate,
    ) -> Result<SettingsResponse, DaemonError> {
        if !matches!(
            update.id.as_str(),
            "connection.post_quantum_key_exchange"
                | "profiles.post_quantum_key_exchange"
                | "outbounds.post_quantum_key_exchange"
        ) {
            return Err(DaemonError::invalid("unknown security tip"));
        }
        let mut state = self.lock();
        let previous = state.settings.security.clone();
        let security = state.settings.security.get_or_insert_with(Default::default);
        if update.dismissed {
            security.dismissed_tips.insert(update.id);
        } else {
            security.dismissed_tips.remove(&update.id);
        }
        if let Err(error) = self.persist(&state) {
            state.settings.security = previous;
            return Err(error);
        }
        Ok(settings_response(
            &state.settings,
            self.ne_ipc_available,
            self.tunnel_template.is_some(),
            state.profiles.profiles().count(),
        ))
    }

    fn reset_settings(&self) -> Result<SettingsResponse, DaemonError> {
        let _lifecycle = self.lifecycle_lock();
        self.validate_native_mode_available(&SettingsDocument::default())?;
        let mut state = self.lock();
        ensure_cleanup_complete(&state)?;
        let previous = state.settings.clone();
        let reset = SettingsDocument::default();
        if state.status.state == "active"
            && mode_change_requires_disconnect(&previous.connection.mode, &reset.connection.mode)
        {
            return Err(DaemonError::new(
                "EINVAL",
                "disconnect before resetting settings that change tunnel or optimizer participation",
                Some("disconnect first, then reset settings"),
                64,
            ));
        }
        self.validate_network_guard_change(&state, &reset)?;
        state.settings = reset;
        let manage_local_proxy =
            !(self.ne_ipc_available && state.settings.connection.mode == "native");
        sync_proxy_after_settings_change(
            &mut state,
            &previous,
            ProxySyncContext {
                manage_os_proxy: self.manage_os_proxy,
                manage_local_proxy,
                state_dir: &self.state_dir,
            },
            Some(self.routing_logs.sink()),
            self.traffic.sink(),
            Some(self.traffic.connection_sink()),
            Some(Arc::clone(&self.traces)),
        )?;
        push_log(&mut state, "info", "settings reset to defaults");
        push_event(&mut state, "settings", "reset");
        let response = settings_response(
            &state.settings,
            self.ne_ipc_available,
            self.tunnel_template.is_some(),
            state.profiles.profiles().count(),
        );
        self.persist_settings_update(&mut state, &previous)?;
        Ok(response)
    }

    fn backup_settings(&self, include_secrets: bool) -> Result<SettingsBackup, DaemonError> {
        let state = self.lock();
        let mut settings = state.settings.clone();
        if !include_secrets {
            settings.subscriptions.hwid.clear();
            settings.subscriptions.custom_params.clear();
        }
        Ok(SettingsBackup {
            schema_version: 1,
            exported_at: Some(now_seconds()),
            settings,
            sections: Vec::new(),
            include_secrets,
        })
    }

    fn restore_settings(
        &self,
        mut backup: SettingsBackup,
    ) -> Result<SettingsResponse, DaemonError> {
        if backup.schema_version != 1 {
            return Err(DaemonError::invalid(format!(
                "settings backup schema_version {} is not supported (expected 1)",
                backup.schema_version
            )));
        }
        backup.settings.shortcuts.migrate_legacy_sidebar();
        validate_settings(&backup.settings)?;
        self.validate_native_mode_available(&backup.settings)?;
        let include_secrets = backup.include_secrets;
        let _lifecycle = self.lifecycle_lock();
        let mut state = self.lock();
        let mut next = ordonnanz_control::daemon::apply_backup_sections(&state.settings, backup)?;
        validate_settings(&next)?;
        self.validate_native_mode_available(&next)?;
        if !include_secrets {
            next.subscriptions.hwid = state.settings.subscriptions.hwid.clone();
            next.subscriptions.custom_params = state.settings.subscriptions.custom_params.clone();
        }
        ensure_cleanup_complete(&state)?;
        let previous = state.settings.clone();
        if state.status.state == "active"
            && mode_change_requires_disconnect(&previous.connection.mode, &next.connection.mode)
        {
            return Err(DaemonError::new(
                "EINVAL",
                "disconnect before restoring settings that change tunnel or optimizer participation",
                Some("disconnect first, then restore the backup"),
                64,
            ));
        }
        self.validate_network_guard_change(&state, &next)?;
        state.settings = next;
        let manage_local_proxy =
            !(self.ne_ipc_available && state.settings.connection.mode == "native");
        sync_proxy_after_settings_change(
            &mut state,
            &previous,
            ProxySyncContext {
                manage_os_proxy: self.manage_os_proxy,
                manage_local_proxy,
                state_dir: &self.state_dir,
            },
            Some(self.routing_logs.sink()),
            self.traffic.sink(),
            Some(self.traffic.connection_sink()),
            Some(Arc::clone(&self.traces)),
        )?;
        push_log(&mut state, "info", "settings restored from backup");
        push_event(&mut state, "settings", "restored");
        let response = settings_response(
            &state.settings,
            self.ne_ipc_available,
            self.tunnel_template.is_some(),
            state.profiles.profiles().count(),
        );
        self.persist_settings_update(&mut state, &previous)?;
        Ok(response)
    }

    fn routing_config(&self) -> Result<RoutingConfigResponse, DaemonError> {
        let state = self.lock();
        Ok(RoutingConfigResponse {
            config: state.applied_config.clone(),
            generation: state.config_generation,
        })
    }

    fn system_monitoring(&self) -> Result<SystemMonitoringResponse, DaemonError> {
        crate::monitoring::collect_monitoring(&self.profiles_dir, &self.state_dir)
            .map_err(|error| DaemonError::new("EMONITOR", redact(&error), None, 1))
    }

    fn settings_capabilities(&self) -> Result<SettingsCapabilitiesResponse, DaemonError> {
        let profile_count = self.lock().profiles.profiles().count();
        Ok(SettingsCapabilitiesResponse {
            capabilities: settings_capabilities(
                self.ne_ipc_available,
                self.tunnel_template.is_some(),
                profile_count,
            ),
        })
    }

    fn traffic(&self) -> Result<TrafficSnapshot, DaemonError> {
        let (bytes_up, bytes_down) = self.traffic.snapshot();
        let (session_bytes_up, session_bytes_down) = self.traffic.session_snapshot();
        let active_connections = self.traces.active_count();
        Ok(TrafficSnapshot {
            at: now_seconds(),
            bytes_up,
            bytes_down,
            session_bytes_up,
            session_bytes_down,
            active_connections: usize::try_from(active_connections).unwrap_or(usize::MAX),
        })
    }

    fn traffic_usage(&self) -> Result<TrafficUsageResponse, DaemonError> {
        Ok(self.traffic.usage())
    }

    fn gaming(
        &self,
        options: Option<ordonnanz_control::daemon::GamingOptions>,
    ) -> Result<serde_json::Value, DaemonError> {
        let mut options = options;
        if let Some(o) = options.as_ref().filter(|o| o.load_geo.is_some()) {
            if o.profile.is_some()
                || o.preference.is_some()
                || o.custom_app.is_some()
                || o.traffic_priority.is_some()
                || o.auto_categories.is_some()
                || o.pause_updates.is_some()
                || o.download.is_some()
            {
                return Err(DaemonError::invalid("Load service lists separately"));
            }
            let hybrid = self.lock().requires_hybrid_key_exchange();
            self.traces
                .load_geo(self.state_dir.clone(), o.load_geo.clone(), hybrid)?;
            options = None;
        }
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "macos", windows)),
            allow(unused_mut)
        )]
        let mut optimizer_bypass_route_changed = false;
        let (active, runtime, preferences, custom_apps, mut status) = {
            let mut state = self.lock();
            if let Some(profile) = options.as_ref().and_then(|o| o.profile) {
                if options.as_ref().is_some_and(|o| {
                    o.download.is_some()
                        || o.preference.is_some()
                        || o.custom_app.is_some()
                        || o.traffic_priority.is_some()
                        || o.auto_categories.is_some()
                        || o.pause_updates.is_some()
                }) {
                    return Err(DaemonError::invalid("Save the optimizer preset separately"));
                }
                options = None;
                let previous = state.optimizer_profile;
                state.optimizer_profile = profile;
                if let Err(error) = self.persist(&state) {
                    state.optimizer_profile = previous;
                    return Err(error);
                }
                self.traces.set_optimizer_profile(profile);
            }
            let download = options.as_mut().and_then(|o| o.download.take());
            let domain_choice = download
                .as_ref()
                .filter(|choice| choice.action.starts_with("domain_"))
                .map(|choice| (choice.token.clone(), choice.action.clone()));
            if download.is_some() {
                if options.as_ref().is_some_and(|o| {
                    o.preference.is_some()
                        || o.custom_app.is_some()
                        || o.traffic_priority.is_some()
                        || o.auto_categories.is_some()
                        || o.pause_updates.is_some()
                }) {
                    return Err(DaemonError::invalid("Change download routing separately"));
                }
                options = None;
            }
            if let Some(mut pref) = options.as_mut().and_then(|o| o.preference.take()) {
                if options.as_ref().is_some_and(|o| {
                    o.pause_updates.is_some()
                        || o.custom_app.is_some()
                        || o.traffic_priority.is_some()
                        || o.auto_categories.is_some()
                }) {
                    return Err(DaemonError::invalid("Save title preferences separately"));
                }
                options = None;
                let known = ordonnanz_gaming::catalog::TITLES
                    .iter()
                    .find(|t| t.id == pref.id);
                let custom = pref.id.strip_prefix("custom:").is_some_and(|name| {
                    !name.trim().is_empty()
                        && name.trim() == name
                        && name.chars().count() <= 60
                        && !name.chars().any(char::is_control)
                });
                if (known.is_none() && !custom)
                    || pref.region.chars().count() > 60
                    || pref.region.chars().any(char::is_control)
                    || pref.ping_ms.is_some_and(|n| n > 60000)
                    || (custom
                        && !state.game_preferences.contains_key(&pref.id)
                        && state
                            .game_preferences
                            .keys()
                            .filter(|k| k.starts_with("custom:"))
                            .count()
                            >= 64)
                {
                    return Err(DaemonError::invalid(
                        "Check title, region and ping or the 64 custom title limit",
                    ));
                }
                pref.region = pref.region.trim().to_owned();
                pref.priority &= known.is_some_and(|t| t.id != "lan");
                pref.always_priority &= known.is_some_and(|t| !t.game && t.id != "lan");
                let previous = state.game_preferences.clone();
                state.game_preferences.insert(pref.id.clone(), pref);
                if let Err(e) = self.persist(&state) {
                    state.game_preferences = previous;
                    return Err(e);
                }
                self.traces.set_game_preferences(&state.game_preferences);
            }
            if let Some(action) = options.as_mut().and_then(|o| o.custom_app.take()) {
                if options.as_ref().is_some_and(|o| {
                    o.pause_updates.is_some()
                        || o.traffic_priority.is_some()
                        || o.auto_categories.is_some()
                }) {
                    return Err(DaemonError::invalid("Change custom app rules separately"));
                }
                options = None;
                let mut updated = state.custom_apps.clone();
                apply_custom_app_action(&mut updated, action)?;
                if updated != state.custom_apps {
                    let previous = state.custom_apps.clone();
                    state.custom_apps = updated;
                    if let Err(error) = self.persist(&state) {
                        state.custom_apps = previous;
                        return Err(error);
                    }
                    self.traces.set_custom_apps(&state.custom_apps);
                }
            }
            if let Some(priority) = options.as_mut().and_then(|o| o.traffic_priority.take()) {
                if options
                    .as_ref()
                    .is_some_and(|o| o.pause_updates.is_some() || o.auto_categories.is_some())
                {
                    return Err(DaemonError::invalid("Change traffic types separately"));
                }
                options = None;
                if priority.downloads_over_apps && !priority.downloads {
                    return Err(DaemonError::invalid(
                        "Enable Prioritize downloads before prioritizing them above apps",
                    ));
                }
                if priority != state.traffic_priority {
                    let previous = state.traffic_priority;
                    state.traffic_priority = priority;
                    if let Err(error) = self.persist(&state) {
                        state.traffic_priority = previous;
                        return Err(error);
                    }
                    self.traces.set_traffic_priority(priority);
                }
            }
            if let Some(categories) = options.as_mut().and_then(|o| o.auto_categories.take()) {
                if options.as_ref().is_some_and(|o| o.pause_updates.is_some()) {
                    return Err(DaemonError::invalid("Save category selection separately"));
                }
                options = None;
                const KNOWN: &[&str] = &[
                    "gaming",
                    "communication",
                    "social",
                    "ai",
                    "development",
                    "streaming",
                    "downloads",
                ];
                if categories.len() > KNOWN.len()
                    || categories
                        .iter()
                        .any(|category| !KNOWN.contains(&category.as_str()))
                {
                    return Err(DaemonError::invalid("Unknown optimizer category"));
                }
                let next: BTreeSet<String> = categories.into_iter().collect();
                if next != state.optimizer_auto_categories {
                    let previous = state.optimizer_auto_categories.clone();
                    state.optimizer_auto_categories = next;
                    if let Err(error) = self.persist(&state) {
                        state.optimizer_auto_categories = previous;
                        return Err(error);
                    }
                    self.traces
                        .set_optimizer_auto_categories(&state.optimizer_auto_categories);
                }
            }
            let active =
                state.status.state == "active" && mode_uses_tun(&state.settings.connection.mode);
            let mut status = self.traces.gaming_status(active, options)?;
            let session = format!(
                "{}-{}-{}",
                state.attempt,
                state.status.since.unwrap_or_default(),
                state.status.generation
            );
            status["session"] = serde_json::json!(session);
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            {
                status["service_keepalive"] = serde_json::json!(active && state.tunnel.is_some());
            }
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            match state
                .tunnel
                .as_ref()
                .filter(|_| active && !state.settings.connection.kill_switch)
            {
                Some(tunnel) => {
                    status["downloads"] = tunnel.download_status(download, &session)?;
                    if let Some(runtime) = &state.runtime {
                        status["domain_routes"] = tunnel.domain_routes().domain_status(
                            &session,
                            Some(runtime.snapshot().generation()),
                            None,
                        )?;
                    }
                }
                None if !active
                    && state.tunnel.is_none()
                    && !state.settings.connection.kill_switch =>
                {
                    status["domain_routes"] = state.pending_domains.domain_status(
                        &format!("next-{session}"),
                        None,
                        download.as_ref(),
                    )?;
                }
                None if download.is_some() => {
                    return Err(DaemonError::invalid(
                        "Direct service routes require TUN without a kill switch",
                    ));
                }
                None => {}
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            if download.is_some() {
                return Err(DaemonError::invalid("Direct service routes unavailable"));
            }
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            if let Some((token, action)) = domain_choice {
                let token_session =
                    if active && state.tunnel.is_some() && !state.settings.connection.kill_switch {
                        session.clone()
                    } else {
                        format!("next-{session}")
                    };
                if let Some(host) =
                    crate::tun_routing::downloads::domain_host_for_token(&token_session, &token)
                {
                    let previous = state.optimizer_direct_domains.clone();
                    match action.as_str() {
                        "domain_direct" => {
                            state.optimizer_direct_domains.insert(host.to_string());
                        }
                        "domain_remove" => {
                            state.optimizer_direct_domains.remove(host);
                            if let Some(applied) = state.applied_config.as_mut() {
                                remove_optimizer_direct_rules(applied, host);
                            }
                            if let Some(route) = state.bypass_route.as_mut() {
                                if let Ok(mut value) = serde_json::to_value(&*route) {
                                    if remove_optimizer_direct_rules(&mut value, host) {
                                        if let Ok(updated) =
                                            serde_json::from_value::<RouteConfig>(value)
                                        {
                                            *route = updated;
                                            optimizer_bypass_route_changed = true;
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    if state.optimizer_direct_domains != previous {
                        let live_generation = (active
                            && state.tunnel.is_some()
                            && !state.settings.connection.kill_switch)
                            .then(|| {
                                state
                                    .runtime
                                    .as_ref()
                                    .map(|runtime| runtime.snapshot().generation())
                            })
                            .flatten();
                        let sync = |state: &ControlState| {
                            state
                                .pending_domains
                                .sync_persistent(&state.optimizer_direct_domains, None);
                            if let Some(tunnel) = &state.tunnel {
                                tunnel.domain_routes().sync_persistent(
                                    &state.optimizer_direct_domains,
                                    live_generation,
                                );
                            }
                        };
                        sync(&state);
                        if let Err(error) = self.persist(&state) {
                            state.optimizer_direct_domains = previous;
                            sync(&state);
                            return Err(error);
                        }
                    }
                }
            }
            status["optimizer_direct_domains"] =
                crate::tun_routing::downloads::direct_domain_rows(&state.optimizer_direct_domains);
            status["traffic_priority"] = serde_json::json!(state.traffic_priority);
            status["auto_categories"] = serde_json::json!(state.optimizer_auto_categories);
            (
                active,
                state.runtime.clone(),
                state.game_preferences.clone(),
                state.custom_apps.clone(),
                status,
            )
        };
        if optimizer_bypass_route_changed {
            let route = self.lock().bypass_route.clone();
            match self.prepare_bypass_runtime(route.as_ref()) {
                Ok(Some(prepared)) => {
                    let mut state = self.lock();
                    if state.bypass_route == route {
                        state.status.generation =
                            prepared.runtime.replace(prepared.router, prepared.pipeline);
                        let _ = self.persist(&state);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    let mut state = self.lock();
                    push_log(
                        &mut state,
                        "warn",
                        format!(
                            "optimizer direct route removed; reconnect to apply the bypass route: {}",
                            redact(&error.message)
                        ),
                    );
                    let _ = self.persist(&state);
                }
            }
        }
        status["preferences"] = serde_json::json!(preferences);
        status["measured_groups"] = (active
            && runtime.is_some_and(|runtime| {
                let snapshot = runtime.snapshot();
                snapshot.has_balancers()
                    && snapshot.observatory().is_some_and(|p| p.tracks_stability())
            }))
        .into();
        let running = crate::gaming::running();
        status["available"] = running.is_some().into();
        let mut titles: Vec<serde_json::Value> = ordonnanz_gaming::catalog::TITLES
            .iter()
            .map(|t| {
                serde_json::json!({
                    "id":t.id, "name":t.name, "game":t.game, "group":t.group, "media":t.media(), "download":t.download(), "geo_tags":crate::optimizer_geo::tags(t.id), "native":t.native(), "service":t.service, "publisher":t.publisher,
                    "region":t.region, "running":running.as_ref().is_some_and(|set|set.contains(t.id))
                })
            })
            .collect();
        for app in custom_apps.values() {
            titles.push(serde_json::json!({
                "id": app.id, "name": app.name, "game": false,
                "media": false, "download": false, "custom": true,
                "process": app.process, "route": app.route, "rules": app.rules,
                "geo_tags": [], "native": true, "service": "", "publisher": null,
                "region": "App rule", "running": false
            }));
        }
        status["titles"] = serde_json::Value::Array(titles);
        Ok(status)
    }

    fn connections(&self) -> Result<ConnectionsResponse, DaemonError> {
        let generation = self.lock().status.generation;
        let mut response = self.traces.connections(generation);
        response.summary.session_bytes = self.traffic.session_bytes_by_decision();
        Ok(response)
    }

    fn proxy_status(&self) -> Result<ProxyStatusResponse, DaemonError> {
        let state = self.lock();
        let mode = state.settings.connection.mode.clone();
        let running = state.local_proxy.is_some();
        let bind = state
            .local_proxy
            .as_ref()
            .map(|proxy| proxy.local_addr().to_string());
        let port = state
            .local_proxy
            .as_ref()
            .map(|proxy| proxy.local_addr().port());
        let detail = if running {
            format!("local mixed proxy listening in {mode} mode")
        } else if mode_uses_local_proxy(&mode) && state.status.state != "active" {
            "connect a profile to start the local mixed proxy".to_string()
        } else if mode == "tun" {
            "local mixed proxy is not enabled in TUN-only mode".to_string()
        } else {
            "local mixed proxy is not running".to_string()
        };
        Ok(ProxyStatusResponse {
            running,
            mode,
            bind,
            port,
            protocols: vec!["http".to_string(), "socks5".to_string()],
            detail,
        })
    }

    fn network_map(&self) -> Result<NetworkMapResponse, DaemonError> {
        let (map, _, _) = self.collect_network_state()?;
        Ok(map)
    }

    fn cleanup_orphans(
        &self,
        request: ordonnanz_control::daemon::OrphanCleanupRequest,
    ) -> Result<ordonnanz_control::daemon::OrphanCleanupResponse, DaemonError> {
        if request.targets.is_empty() || request.targets.len() > 64 {
            return Err(DaemonError::invalid(
                "Select between one and 64 cleanup findings",
            ));
        }
        let busy = || {
            DaemonError::new(
                "EBUSY",
                "Disconnect before cleaning up orphan leftovers",
                None,
                1,
            )
        };
        let _admission = self.admission.try_lock().map_err(|_| busy())?;
        let _lifecycle = self.lifecycle_lock();
        {
            let state = self.lock();
            if !matches!(state.status.state.as_str(), "idle" | "error") || state.tunnel.is_some() {
                return Err(busy());
            }
        }
        let (map, observations, context) = self.collect_network_state()?;
        if observations.processes.is_empty() {
            return Err(DaemonError::new(
                "EIO",
                "The process table could not be verified. No cleanup was attempted.",
                None,
                1,
            ));
        }
        let mut targets = request.targets;
        let mut seen = BTreeSet::new();
        targets.retain(|finding| {
            seen.insert((finding.kind.clone(), finding.target.clone(), finding.pid))
        });
        let actions = crate::detected_apps::cleanup_orphans(
            &targets,
            &map.orphans,
            &observations.processes,
            &observations.listeners,
            &context,
            std::process::id(),
        );
        let mut state = self.lock();
        for action in &actions {
            let line = redact(&format!(
                "orphan cleanup: {} {} — {}",
                action.result, action.kind, action.detail
            ));
            if matches!(action.result.as_str(), "stop_requested" | "cleared") {
                push_log(&mut state, "info", line.clone());
                push_event(&mut state, "orphan_cleanup", line);
            } else {
                push_log(&mut state, "warn", line);
            }
        }
        self.persist(&state)?;
        Ok(ordonnanz_control::daemon::OrphanCleanupResponse { actions })
    }

    fn import_sources(&self) -> Result<ImportSourcesResponse, DaemonError> {
        Ok(crate::client_import::list_sources())
    }

    fn import_from_client(
        &self,
        request: ImportFromClientRequest,
    ) -> Result<ImportFromClientResponse, DaemonError> {
        let roots = crate::client_import::default_import_roots();
        let response =
            crate::client_import::import_from_source_in(&roots, &request, &self.profiles_dir)
                .map_err(|error| DaemonError::new("EIMPORT", redact(&error), None, 1))?;
        let imported = response
            .profiles
            .iter()
            .filter(|profile| profile.status == "imported")
            .count();
        if imported > 0 {
            let mut state = self.lock();
            let timestamp = rfc3339(now_seconds());
            sync_profile_store(&mut state.profiles, &self.profiles_dir, &timestamp)?;
            push_log(
                &mut state,
                "info",
                format!(
                    "imported {imported} profile(s) from {}",
                    request.source_id.trim()
                ),
            );
            push_event(
                &mut state,
                "import",
                format!("source={} profiles={imported}", request.source_id.trim()),
            );
            self.persist(&state)?;
        }
        Ok(response)
    }

    fn bypass_catalog(&self) -> Result<BypassCatalogResponse, DaemonError> {
        Ok(crate::routing_bypass::preset_catalog())
    }

    fn resolve_bypass(
        &self,
        request: BypassResolveRequest,
    ) -> Result<BypassResolveResponse, DaemonError> {
        self.execute_bypass(request, &mut |_| {})
    }

    fn start_bypass_job(
        &self,
        request: BypassResolveRequest,
    ) -> Result<BypassJobView, DaemonError> {
        Self::validate_bypass_request(&request)?;
        let mut state = self.lock();
        let id = state.next_bypass_job_id;
        state.next_bypass_job_id = state.next_bypass_job_id.saturating_add(1);
        let job = BypassJobView {
            id,
            status: "running".to_string(),
            stage: "queued".to_string(),
            message: "Preparing bypass profile download…".to_string(),
            progress: 0,
            downloaded_files: 0,
            downloaded_bytes: 0,
            result: None,
            error: None,
            started_at: now_seconds(),
            finished_at: None,
        };
        state.bypass_jobs.insert(id, job.clone());
        if state.bypass_jobs.len() > 16 {
            let excess = state.bypass_jobs.len() - 16;
            let stale: Vec<u64> = state
                .bypass_jobs
                .keys()
                .copied()
                .filter(|key| *key != id)
                .take(excess)
                .collect();
            for key in stale {
                state.bypass_jobs.remove(&key);
            }
        }
        drop(state);
        let backend = self.clone();
        std::thread::spawn(move || backend.run_bypass_job(id, request));
        Ok(job)
    }

    fn bypass_job(&self, id: u64) -> Result<BypassJobView, DaemonError> {
        let state = self.lock();
        state
            .bypass_jobs
            .get(&id)
            .cloned()
            .ok_or_else(|| DaemonError::not_found(format!("bypass job `{id}` does not exist")))
    }
    fn tests(&self) -> Result<TestListResponse, DaemonError> {
        let state = self.lock();
        Ok(test_list(&state))
    }

    fn create_test(&self, request: TestRequest) -> Result<TestJobView, DaemonError> {
        let mut state = self.lock();
        let normalized = validate_test_request(&state.settings, request)?;
        if normalized.kind == "gaming_latency" && state.status.state != "active" {
            return Err(DaemonError::invalid(
                "Connect before testing a gaming service",
            ));
        }
        let connection_attempt = if let Some(path) = normalized.network_path {
            if state.status.state != "active" {
                return Err(DaemonError::invalid(
                    "The VPN connection changed. Open the profile test again.",
                ));
            }
            if path == ProfileTestPath::Direct && state.settings.connection.kill_switch {
                return Err(DaemonError::invalid(
                    "The kill switch blocks direct tests. Choose Use current VPN.",
                ));
            }
            Some(state.attempt)
        } else if matches!(normalized.kind.as_str(), "latency" | "gaming_latency")
            && normalized.profile.is_none()
            && state.status.state == "active"
        {
            Some(state.attempt)
        } else {
            None
        };
        let id = state.next_test_id;
        state.next_test_id = state.next_test_id.saturating_add(1);
        let job = TestJob {
            id,
            request: normalized,
            connection_attempt,
            status: "queued".to_string(),
            created_at: now_seconds(),
            started_at: None,
            finished_at: None,
            result: None,
            error: None,
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let view = test_job_view(&job);
        let kind = job.request.kind.clone();
        state.test_jobs.push(job);
        push_log(
            &mut state,
            "info",
            format!("network test {id} ({kind}) queued"),
        );
        push_event(
            &mut state,
            "test",
            format!("id={id} kind={kind} status=queued"),
        );
        self.test_condvar.notify_all();
        self.persist(&state)?;
        Ok(view)
    }

    fn test_job(&self, id: u64) -> Result<TestJobView, DaemonError> {
        let state = self.lock();
        state
            .test_jobs
            .iter()
            .find(|job| job.id == id)
            .map(test_job_view)
            .ok_or_else(|| DaemonError::not_found(format!("test job `{id}` does not exist")))
    }

    fn cancel_test(&self, id: u64) -> Result<TestJobView, DaemonError> {
        let mut state = self.lock();
        let Some(job) = state.test_jobs.iter_mut().find(|job| job.id == id) else {
            return Err(DaemonError::not_found(format!(
                "test job `{id}` does not exist"
            )));
        };
        if matches!(job.status.as_str(), "queued" | "running") {
            job.cancel.store(true, Ordering::SeqCst);
            let was_queued = job.status == "queued";
            job.status = "cancelled".to_string();
            job.finished_at = Some(now_seconds());
            job.error = Some(if was_queued {
                "cancelled before start".to_string()
            } else {
                "cancelled".to_string()
            });
            let kind = job.request.kind.clone();
            push_log(
                &mut state,
                "info",
                format!("network test {id} ({kind}) cancelled"),
            );
            push_event(
                &mut state,
                "test",
                format!("id={id} kind={kind} status=cancelled"),
            );
            self.test_condvar.notify_all();
            self.persist(&state)?;
        }
        state
            .test_jobs
            .iter()
            .find(|job| job.id == id)
            .map(test_job_view)
            .ok_or_else(|| DaemonError::not_found(format!("test job `{id}` does not exist")))
    }

    fn test_outbound(
        &self,
        request: OutboundTestRequest,
    ) -> Result<OutboundTestResponse, DaemonError> {
        let (server, port, timeout) = validate_outbound_test_request(request)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| {
                DaemonError::new(
                    "EIO",
                    format!("cannot start outbound test runtime: {error}"),
                    None,
                    1,
                )
            })?;
        let started = Instant::now();
        let outcome: std::result::Result<std::net::SocketAddr, String> = runtime.block_on(async {
            let deadline = tokio::time::Instant::now() + timeout;
            let resolved = match tokio::time::timeout_at(
                deadline,
                tokio::net::lookup_host((server.as_str(), port)),
            )
            .await
            {
                Ok(Ok(addresses)) => addresses.collect::<Vec<_>>(),
                Ok(Err(error)) => {
                    return Err(format!("DNS lookup failed: {}", redact(&error.to_string())));
                }
                Err(_) => return Err("DNS lookup timed out".to_string()),
            };
            if resolved.is_empty() {
                return Err("DNS lookup returned no addresses".to_string());
            }
            let mut last_error: Option<String> = None;
            for address in resolved {
                match tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(address))
                    .await
                {
                    Ok(Ok(_stream)) => return Ok(address),
                    Ok(Err(error)) => last_error = Some(redact(&error.to_string())),
                    Err(_) => last_error = Some("connection timed out".to_string()),
                }
                if tokio::time::Instant::now() >= deadline {
                    last_error = Some("connection timed out".to_string());
                    break;
                }
            }
            Err(last_error.unwrap_or_else(|| "connection failed".to_string()))
        });
        let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        match outcome {
            Ok(address) => Ok(OutboundTestResponse {
                server: server.clone(),
                port,
                status: "reachable".to_string(),
                latency_ms: Some(latency_ms),
                detail: format!(
                    "TCP connection to {address} succeeded in {latency_ms} ms. Server reachability only; credentials and protocol handshake are verified when you connect."
                ),
            }),
            Err(reason) => {
                let detail = format!("TCP connection to {server}:{port} failed: {reason}");
                Ok(OutboundTestResponse {
                    server,
                    port,
                    status: "failed".to_string(),
                    latency_ms: None,
                    detail,
                })
            }
        }
    }

    fn balancer_status(&self) -> Result<ordonnanz_control::BalancerStatusResponse, DaemonError> {
        let snapshot = {
            let state = self.lock();
            if state.status.state == "active" && !state.cleanup_pending {
                state.runtime.as_ref().map(|runtime| runtime.snapshot())
            } else {
                None
            }
        };
        Ok(crate::balancer_status::read(snapshot.as_deref()))
    }

    fn resolve_route(&self, query: RouteResolveQuery) -> Result<RouteResolveResponse, DaemonError> {
        let state = self.lock();
        let runtime = state.runtime.as_ref().ok_or_else(|| {
            DaemonError::new(
                "ENOENT",
                "no active profile",
                Some("run POST /v1/up with a profile first"),
                1,
            )
        })?;
        let network = match query.network.as_str() {
            "tcp" => Network::Tcp,
            "udp" => Network::Udp,
            _ => return Err(DaemonError::invalid("`network` must be tcp or udp")),
        };
        let snapshot = runtime.snapshot();
        let route_query = if let Ok(ip) = query.target.parse::<IpAddr>() {
            Query::ip(ip, query.port, network)
        } else {
            Query::domain(&query.target, query.port, network)
        };
        let trace = snapshot.trace(&route_query);
        let stage = match trace.decision.stage {
            TraceStage::Domain => "domain",
            TraceStage::Ip => "ip",
            TraceStage::Final => "final",
        };
        Ok(RouteResolveResponse {
            target: query.target,
            network: query.network,
            port: query.port,
            outbound: trace.decision.outbound,
            rule: trace.decision.rule,
            stage: stage.to_string(),
            generation: trace.generation,
        })
    }

    fn resolve_route_trace(
        &self,
        query: RouteResolveQuery,
    ) -> Result<RouteTraceResponse, DaemonError> {
        let state = self.lock();
        let runtime = state.runtime.as_ref().ok_or_else(|| {
            DaemonError::new(
                "ENOENT",
                "no active profile",
                Some("run POST /v1/up with a profile first"),
                1,
            )
        })?;
        let network = match query.network.as_str() {
            "tcp" => Network::Tcp,
            "udp" => Network::Udp,
            _ => return Err(DaemonError::invalid("`network` must be tcp or udp")),
        };
        let snapshot = runtime.snapshot();
        let route_query = if let Ok(ip) = query.target.parse::<IpAddr>() {
            Query::ip(ip, query.port, network)
        } else {
            Query::domain(&query.target, query.port, network)
        };
        let trace = snapshot.trace(&route_query);
        let stage = match trace.decision.stage {
            TraceStage::Domain => "domain",
            TraceStage::Ip => "ip",
            TraceStage::Final => "final",
        };
        let balancer = snapshot
            .balancers()
            .any(|(tag, _)| tag == trace.decision.outbound)
            .then(|| ordonnanz_control::daemon::RouteTraceBalancerView {
                tag: trace.decision.outbound.clone(),
                last_selection: snapshot
                    .balancer_activity()
                    .remove(&trace.decision.outbound)
                    .map(crate::balancer_status::selection_view),
            });
        Ok(RouteTraceResponse {
            target: query.target,
            network: query.network,
            port: query.port,
            generation: trace.generation,
            matches: trace
                .matches
                .into_iter()
                .map(|matched| RouteTraceMatchView {
                    rule: matched.rule,
                    outbound: matched.outbound,
                    stage: match matched.stage {
                        TraceStage::Domain => "domain",
                        TraceStage::Ip => "ip",
                        TraceStage::Final => "final",
                    }
                    .to_string(),
                    result: match matched.result {
                        TraceResult::Hit => "hit",
                        TraceResult::Miss => "miss",
                        TraceResult::Skipped => "skipped",
                    }
                    .to_string(),
                })
                .collect(),
            outbound: trace.decision.outbound,
            balancer,
            rule: trace.decision.rule,
            stage: stage.to_string(),
            final_answer: trace.decision.is_final,
            candidates: trace.counters.candidates,
            rules_checked: trace.counters.rules_checked,
        })
    }

    fn dns_status(&self) -> Result<DnsStatusResponse, DaemonError> {
        let state = self.lock();
        let preferences = state.dns_preferences.clone();
        let snapshot = state.runtime.as_ref().map(|runtime| runtime.snapshot());
        let pipeline = snapshot.as_ref().map(|snapshot| snapshot.dns_pipeline());
        let config = if state.dns.is_some() {
            pipeline.map(Pipeline::configuration).or_else(|| {
                state.dns.as_ref().map(|dns| {
                    (
                        dns.servers.as_slice(),
                        dns.rules.as_slice(),
                        dns.final_server.as_deref(),
                    )
                })
            })
        } else {
            None
        };
        let (mode, servers, final_server, local_server, remote_server, rules) = match config {
            Some((servers, rules, final_server)) => {
                let fastest = |path| {
                    pipeline
                        .and_then(|pipeline| {
                            pipeline.fastest_server(path, now_seconds().max(0) as u64)
                        })
                        .map(|server| server.tag.clone())
                };
                (
                    "captured-local".to_string(),
                    dns_server_views(servers),
                    final_server.map(str::to_string),
                    fastest(RouteDisposition::Direct).or_else(|| dns_local_server_tag(servers)),
                    fastest(RouteDisposition::Proxy)
                        .or_else(|| dns_remote_server_tag(servers, final_server)),
                    dns_rule_views(rules),
                )
            }
            None => (
                "disabled".to_string(),
                Vec::new(),
                None,
                None,
                None,
                Vec::new(),
            ),
        };
        let cache_entries = pipeline.map_or(0, Pipeline::cache_len);
        let udp_dns_available = state
            .outbound
            .as_ref()
            .is_none_or(|outbound| outbound.supports_udp_association());
        let encrypted_dns_fallback = !udp_dns_available
            && state.dns.as_ref().is_some_and(|dns| {
                dns.servers
                    .iter()
                    .any(|server| is_encrypted_dns_address(&server.address))
            });
        Ok(DnsStatusResponse {
            mode,
            servers,
            final_server,
            cache_entries,
            generation: state.status.generation,
            udp_dns_available,
            encrypted_dns_fallback,
            remote_preference: preferences.remote,
            local_preference: preferences.local,
            resolver_options: dns_resolver_options(
                udp_dns_available,
                state.bypass_route.as_ref().is_some_and(|route| {
                    route
                        .rules
                        .iter()
                        .any(crate::routing_bypass::is_iran_bypass_rule)
                }),
            ),
            local_server,
            remote_server,
            rules,
        })
    }

    fn dns_query(&self, request: DnsQueryRequest) -> Result<DnsQueryResponse, DaemonError> {
        let started = Instant::now();
        let qtype_label = request
            .qtype
            .as_deref()
            .unwrap_or("A")
            .trim()
            .to_ascii_uppercase();
        let qtype = match qtype_label.as_str() {
            "A" => RecordType::A,
            "AAAA" => RecordType::Aaaa,
            _ => return Err(DaemonError::invalid("qtype must be A or AAAA")),
        };
        if request.name.trim().is_empty() || request.name.len() > 253 {
            return Err(DaemonError::invalid("DNS name must be 1 to 253 characters"));
        }
        let name = request.name.trim().to_string();
        let (active_runtime, snapshot, outbound, timeout, tunnel_upstream) = {
            let state = self.lock();
            let runtime = state.runtime.as_ref().ok_or_else(|| {
                DaemonError::new(
                    "ENOENT",
                    "no active profile",
                    Some("run POST /v1/up with a profile first"),
                    1,
                )
            })?;
            let outbound = state
                .outbound
                .clone()
                .ok_or_else(|| DaemonError::new("ENOENT", "no active tunnel outbound", None, 1))?;
            (
                Arc::clone(runtime),
                runtime.snapshot(),
                outbound,
                Duration::from_secs(state.settings.testing.timeout_secs.clamp(1, 10)),
                state
                    .tunnel
                    .as_ref()
                    .and_then(|tunnel| tunnel.dns_upstream()),
            )
        };
        let trace = snapshot.trace(&Query::domain(&name, 443, Network::Tcp));
        let route_outbound = Some(trace.decision.outbound.clone());
        let route_rule = trace.decision.rule;
        let route_stage = Some(dns_route_stage_label(trace.decision.stage).to_string());
        let disposition = dns_route_disposition(&trace.decision.outbound);
        let question = Question {
            name: name.clone(),
            qtype,
        };
        let now = now_seconds().max(0) as u64;
        let result = match tunnel_upstream {
            Some(upstream) => snapshot.resolve_dns_for_route(&question, upstream.as_ref(), now),
            None => {
                // `OutboundDnsUpstream` drives its async exchange with `Handle::block_on`, which
                // needs worker threads to drive IO and timers; a current-thread runtime would
                // hang here while holding the DNS pipeline lock and freeze control requests.
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .map_err(|error| {
                        DaemonError::new(
                            "EIO",
                            format!("cannot start DNS query runtime: {error}"),
                            None,
                            1,
                        )
                    })?;
                let upstream = SplitDnsUpstream::new(
                    outbound,
                    timeout,
                    runtime.handle().clone(),
                    Arc::clone(&active_runtime),
                    query_local_dns_servers(),
                    None,
                    None,
                );
                snapshot.resolve_dns_for_route(&question, &upstream, now)
            }
        };
        let latency_ms = elapsed_ms(started);
        let (status, answers, source, server, detail, forced_path) = match result {
            Ok(resolution) => (
                "ok",
                resolution.answers.iter().map(ToString::to_string).collect(),
                Some(
                    match resolution.source {
                        AnswerSource::Hosts => "hosts",
                        AnswerSource::FakeIp => "fake_ip",
                        AnswerSource::Cache => "cache",
                        AnswerSource::CachedStale => "cached_stale",
                        AnswerSource::Upstream => "upstream",
                    }
                    .to_string(),
                ),
                resolution.server,
                None,
                None,
            ),
            Err(DnsError::Blocked { .. }) => (
                "blocked",
                Vec::new(),
                None,
                None,
                Some("blocked by DNS pipeline policy".to_string()),
                Some("blocked".to_string()),
            ),
            Err(error) => (
                "error",
                Vec::new(),
                None,
                None,
                Some(redact(&error.to_string())),
                None,
            ),
        };
        let (resolver_address, resolver_path) = match forced_path {
            Some(path) => (None, Some(path)),
            None => server
                .as_deref()
                .and_then(|tag| {
                    let server = snapshot
                        .dns_pipeline()
                        .configuration()
                        .0
                        .iter()
                        .find(|server| server.tag == tag)?;
                    Some((
                        Some(server.address.clone()),
                        Some(server_path_label(server, disposition).to_string()),
                    ))
                })
                .unwrap_or((None, None)),
        };
        let response = DnsQueryResponse {
            name,
            qtype: qtype_label,
            status: status.to_string(),
            answers,
            source,
            server,
            detail,
            cache_entries: snapshot.dns_cache_len(),
            route_outbound,
            route_rule,
            route_stage,
            resolver_address,
            resolver_path,
            latency_ms,
        };
        match response.status.as_str() {
            "ok" => {
                let answers = if response.answers.is_empty() {
                    "no answers".to_string()
                } else {
                    response.answers.join(", ")
                };
                self.routing_logs.record(
                    "info",
                    "dns",
                    format!(
                        "dns: exchanged {} {} -> {answers} (source {}, {}ms)",
                        response.qtype,
                        response.name,
                        response.source.as_deref().unwrap_or("upstream"),
                        elapsed_ms(started)
                    ),
                );
            }
            "blocked" => self.routing_logs.record(
                "warn",
                "dns",
                format!(
                    "dns: {} {} blocked by policy ({}ms)",
                    response.qtype,
                    response.name,
                    elapsed_ms(started)
                ),
            ),
            _ => self.routing_logs.record(
                "warn",
                "dns",
                format!(
                    "dns: {} {} failed: {} ({}ms)",
                    response.qtype,
                    response.name,
                    response.detail.as_deref().unwrap_or("unknown error"),
                    elapsed_ms(started)
                ),
            ),
        }
        Ok(response)
    }

    fn dns_flush(&self) -> Result<DnsFlushResponse, DaemonError> {
        let mut state = self.lock();
        let dropped = state
            .runtime
            .as_ref()
            .map_or(0, |runtime| runtime.snapshot().flush_dns_cache());
        if dropped > 0 {
            push_log(
                &mut state,
                "info",
                format!("DNS cache flushed ({dropped} entries)"),
            );
            push_event(&mut state, "dns", format!("flushed={dropped}"));
            self.persist(&state)?;
        }
        Ok(DnsFlushResponse {
            entries_dropped: dropped,
        })
    }

    fn dns_probe(&self, request: DnsProbeRequest) -> Result<DnsProbeResponse, DaemonError> {
        let timeout_secs = request.timeout_secs.unwrap_or(5).clamp(1, 15);
        let outbound = {
            let state = self.lock();
            state.outbound.clone().ok_or_else(|| {
                DaemonError::new(
                    "ENOENT",
                    "no active tunnel outbound",
                    Some("run POST /v1/up with a profile first"),
                    1,
                )
            })?
        };
        let timeout = Duration::from_secs(timeout_secs);
        let mut endpoints: Vec<(&'static str, &'static str, &'static str, &'static str)> =
            Vec::new();
        for resolver in &ordonnanz_dns::PUBLIC_DNS_RESOLVERS {
            endpoints.push((resolver.id, resolver.label, "doh", resolver.doh));
            endpoints.push((resolver.id, resolver.label, "dot", resolver.dot));
        }
        let results: Vec<Result<Duration, DnsError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = endpoints
                .iter()
                .map(|(_, _, _, endpoint)| {
                    let outbound = outbound.clone();
                    scope.spawn(move || probe_encrypted_dns_endpoint(&outbound, endpoint, timeout))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| {
                        Err(DnsError::Upstream(
                            "encrypted DNS probe thread panicked".to_string(),
                        ))
                    })
                })
                .collect()
        });
        let mut probes = Vec::with_capacity(endpoints.len());
        for ((provider, label, protocol, endpoint), result) in endpoints.into_iter().zip(results) {
            let (status, latency_ms, detail) = match result {
                Ok(elapsed) => {
                    let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
                    (
                        "reachable".to_string(),
                        Some(ms),
                        format!("Answered a test query in {ms} ms through the active profile."),
                    )
                }
                Err(error) => ("failed".to_string(), None, redact(&error.to_string())),
            };
            probes.push(DnsEndpointProbeView {
                provider: provider.to_string(),
                label: label.to_string(),
                protocol: protocol.to_string(),
                endpoint: endpoint.to_string(),
                status,
                latency_ms,
                detail,
            });
        }
        let reachable: Vec<String> = probes
            .iter()
            .filter(|probe| probe.status == "reachable")
            .map(|probe| format!("{} {}", probe.provider, probe.protocol))
            .collect();
        self.routing_logs.record(
            "info",
            "dns",
            if reachable.is_empty() {
                "dns: encrypted resolver probe found no reachable public resolver".to_string()
            } else {
                format!(
                    "dns: encrypted resolver probe reachable: {}",
                    reachable.join(", ")
                )
            },
        );
        Ok(DnsProbeResponse { probes })
    }

    fn set_dns_preferences(
        &self,
        request: DnsPreferencesRequest,
    ) -> Result<DnsStatusResponse, DaemonError> {
        let (changed, reconnect, active_name) = {
            let mut state = self.lock();
            let udp_available = state
                .outbound
                .as_ref()
                .is_none_or(|outbound| outbound.supports_udp_association());
            let mut next = state.dns_preferences.clone();
            if let Some(remote) = request.remote.as_deref() {
                next.remote = normalize_remote_dns_preference(remote, udp_available)
                    .map_err(DaemonError::invalid)?;
            }
            if let Some(local) = request.local.as_deref() {
                next.local = normalize_local_dns_preference(local).map_err(DaemonError::invalid)?;
            }
            let changed = next != state.dns_preferences;
            if cfg!(any(target_os = "linux", target_os = "macos"))
                && changed
                && state.settings.connection.kill_switch
                && matches!(state.status.state.as_str(), "active" | "starting")
            {
                return Err(DaemonError::invalid(
                    "Disconnect before changing DNS preferences while using the kill switch",
                ));
            }
            if !changed {
                (false, false, None)
            } else {
                let previous = std::mem::replace(&mut state.dns_preferences, next);
                if let Err(error) = self.persist(&state) {
                    state.dns_preferences = previous;
                    return Err(error);
                }
                let mode = state.settings.connection.mode.clone();
                let native_active =
                    self.ne_ipc_available && mode == "native" && state.status.state == "active";
                let reconnect = state.status.state == "active" && !native_active;
                let active_name = state.status.profile.clone();
                push_log(&mut state, "info", "DNS preferences updated".to_string());
                push_event(
                    &mut state,
                    "dns",
                    "resolver preferences updated".to_string(),
                );
                (true, reconnect, active_name)
            }
        };
        if changed {
            self.routing_logs.record(
                "info",
                "dns",
                "dns: resolver preferences updated".to_string(),
            );
            if reconnect {
                if let Some(name) = active_name {
                    let _ = self.down(DownRequest {
                        force: Some(true),
                        reconcile: None,
                    });
                    self.up(UpRequest {
                        profile: Some(name),
                        wait: Some(true),
                        ..UpRequest::default()
                    })?;
                }
            }
        }
        self.dns_status()
    }

    fn probe(&self, request: ProbeRequest) -> Result<ProbeResponse, DaemonError> {
        let timeout_secs = request.timeout_secs.unwrap_or(3).max(1);
        Ok(ProbeResponse {
            timeout_secs,
            probes: Vec::new(),
        })
    }

    fn logs(&self, _follow: bool, since: Option<usize>) -> Result<Vec<LogEntry>, DaemonError> {
        let state = self.lock();
        let start = since.unwrap_or(0).min(state.logs.len());
        Ok(state.logs[start..].to_vec())
    }

    fn routing_logs(&self, since: Option<usize>) -> Result<Vec<RoutingLogEntry>, DaemonError> {
        Ok(self.routing_logs.entries(since))
    }

    fn events(&self) -> Result<Vec<EventEntry>, DaemonError> {
        Ok(self.lock().events.clone())
    }

    fn clear_logs(&self) -> Result<LogClearResponse, DaemonError> {
        let mut state = self.lock();
        let entries_cleared = state.logs.len();
        if entries_cleared == 0 {
            return Ok(LogClearResponse { entries_cleared });
        }
        state.logs.clear();
        self.persist(&state)?;
        Ok(LogClearResponse { entries_cleared })
    }

    fn clear_routing_logs(&self) -> Result<LogClearResponse, DaemonError> {
        let state = self.lock();
        let entries_cleared = self.routing_logs.snapshot().len();
        if entries_cleared == 0 {
            return Ok(LogClearResponse { entries_cleared });
        }
        self.routing_logs.clear();
        self.persist(&state)?;
        Ok(LogClearResponse { entries_cleared })
    }

    fn clear_events(&self) -> Result<LogClearResponse, DaemonError> {
        let mut state = self.lock();
        let entries_cleared = state.events.len();
        if entries_cleared == 0 {
            return Ok(LogClearResponse { entries_cleared });
        }
        state.events.clear();
        self.persist(&state)?;
        Ok(LogClearResponse { entries_cleared })
    }

    fn spans(&self) -> Result<Vec<FlowSpan>, DaemonError> {
        Ok(self.flow_spans())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn usable_update_canary(address: std::net::SocketAddr) -> bool {
    address.port() != 0 && !address.ip().is_unspecified() && !address.ip().is_multicast()
}

fn spawn_termination_cleanup(backend: Arc<ControlBackend>, socket: PathBuf, watch_stdin: bool) {
    let (parent_closed_tx, mut parent_closed_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let mut watching_parent = watch_stdin;
    if watch_stdin {
        let owner = backend.clone();
        let spawned = std::thread::Builder::new()
            .name("ordonnanzd-parent-watch".to_string())
            .spawn(move || {
                use ordonnanz_ipc::parent_watch::{ParentWatchEnd, watch_updates};

                let stdin = std::io::stdin();
                let end = watch_updates(stdin.lock(), std::io::stdout(), |action| {
                    owner.update_transition(action, "")
                });
                if end == ParentWatchEnd::Closed {
                    let _ = parent_closed_tx.send(());
                }
            });
        if spawned.is_err() {
            watching_parent = false;
        }
    }
    let _ = std::thread::Builder::new()
        .name("ordonnanzd-shutdown".to_string())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                #[cfg(unix)]
                {
                    let mut terminate = match tokio::signal::unix::signal(
                        tokio::signal::unix::SignalKind::terminate(),
                    ) {
                        Ok(signal) => signal,
                        Err(_) => return,
                    };
                    let mut interrupt = match tokio::signal::unix::signal(
                        tokio::signal::unix::SignalKind::interrupt(),
                    ) {
                        Ok(signal) => signal,
                        Err(_) => return,
                    };
                    loop {
                        tokio::select! {
                            _ = terminate.recv() => break,
                            _ = interrupt.recv() => break,
                            event = parent_closed_rx.recv(), if watching_parent => {
                                match event {
                                    Some(()) => break,
                                    None => watching_parent = false,
                                }
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let ctrl_c = tokio::signal::ctrl_c();
                    tokio::pin!(ctrl_c);
                    loop {
                        tokio::select! {
                            _ = &mut ctrl_c => break,
                            event = parent_closed_rx.recv(), if watching_parent => {
                                match event {
                                    Some(()) => break,
                                    None => watching_parent = false,
                                }
                            }
                        }
                    }
                }
            });
            let needs_down = backend
                .status()
                .map(|status| status.state != "idle")
                .unwrap_or(true);
            if needs_down {
                let _ = backend.stop_connection(DownRequest {
                    force: Some(true),
                    reconcile: None,
                });
            }
            let _ = std::fs::remove_file(&socket);
            std::process::exit(0);
        });
}

/// Version and executable size captured once when this daemon process starts.
fn running_core_identity() -> &'static (String, u64) {
    static IDENTITY: OnceLock<(String, u64)> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let binary_bytes = std::env::current_exe()
            .ok()
            .and_then(|path| std::fs::metadata(path).ok())
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        (env!("CARGO_PKG_VERSION").to_string(), binary_bytes)
    })
}

/// Serve the daemon control socket until the process is stopped.
///
/// # Errors
///
/// Returns an error when the state cannot be recovered or the socket cannot be served.
pub fn serve(args: &ServeArgs) -> Result<ExitCode> {
    let _ = running_core_identity();
    // GUI-launched processes inherit launchd's low soft open-file limit (256 on macOS);
    // raise it before active flows and control connections exhaust descriptors.
    let _ = ordonnanz_control::raise_open_file_limit();
    let socket = args.socket.clone().unwrap_or_else(default_control_endpoint);
    let profiles_dir = args
        .profiles_dir
        .clone()
        .unwrap_or_else(default_profiles_dir);
    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    #[cfg(target_os = "linux")]
    {
        match crate::driver::recover_stale_resolver(&state_dir) {
            Ok(true) => {
                eprintln!("ordonnanzd: restored stale Linux resolver state from a previous session")
            }
            Ok(false) => {}
            Err(error) => eprintln!(
                "ordonnanzd: stale Linux resolver state could not be restored: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            ),
        }
    }
    let tunnel_template = args.helper_socket.clone().map(|helper_socket| UpArgs {
        helper_socket,
        state_dir: Some(state_dir.clone()),
        interface: args.interface.clone(),
        profile: None,
        server: None,
        mtu: args.mtu,
        probe_dns: args.probe_dns,
        probe_stun: args.probe_stun,
        probe_canary: args.probe_canary,
        canary_domain: args.canary_domain.clone(),
        probe_timeout_secs: args.probe_timeout_secs,
    });
    #[cfg(target_os = "linux")]
    {
        match ordonnanz_platform::linux_system_proxy::recover_stale(
            &ordonnanz_platform::linux_resolver::SystemResolverRunner,
            &state_dir,
        ) {
            Ok(true) => eprintln!(
                "ordonnanzd: restored stale Linux system proxy snapshot from a previous session"
            ),
            Ok(false) => {}
            Err(error) => eprintln!(
                "ordonnanzd: stale Linux system proxy state could not be restored: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            ),
        }
    }
    #[cfg(target_os = "windows")]
    {
        match ordonnanz_platform::windows_system_proxy::recover_stale(&state_dir) {
            Ok(true) => eprintln!(
                "ordonnanzd: restored stale Windows system proxy snapshot from a previous session"
            ),
            Ok(false) => {}
            Err(error) => eprintln!(
                "ordonnanzd: stale Windows system proxy state could not be restored: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            ),
        }
    }
    let ne_mach_service = if args.ne_socket.is_some() {
        None
    } else {
        args.ne_mach_service.clone()
    };
    let ne_ipc_available = cfg!(unix) && (args.ne_socket.is_some() || ne_mach_service.is_some());
    let manage_os_proxy =
        (cfg!(target_os = "macos") || cfg!(target_os = "linux") || cfg!(target_os = "windows"))
            && !args.no_os_proxy;
    let backend = Arc::new(ControlBackend::open(
        profiles_dir,
        state_dir,
        tunnel_template,
        manage_os_proxy,
        ne_ipc_available,
        ne_mach_service,
    )?);
    #[cfg(unix)]
    if let Some(ne_socket) = args.ne_socket.clone() {
        crate::ne_server::spawn(ne_socket, Arc::clone(&backend))?;
    }
    spawn_test_worker(Arc::clone(&backend));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    spawn_tunnel_health_worker(Arc::clone(&backend));
    let iran_scheduler = Arc::clone(&backend);
    std::thread::spawn(move || {
        loop {
            if let Err(error) = iran_scheduler.refresh_iran_hosted_domains() {
                eprintln!(
                    "ordonnanzd: hosted-domain update failed: {}",
                    redact(&error.message)
                );
            }
            std::thread::sleep(Duration::from_secs(60 * 60));
        }
    });
    let scheduler = Arc::clone(&backend);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(30));
            let due: Vec<String> = {
                let state = scheduler.lock();
                let now = now_seconds();
                state
                    .subscriptions
                    .iter()
                    .filter(|meta| {
                        let base = meta.last_checked_at.unwrap_or(meta.created_at);
                        meta.enabled
                            && meta.interval_secs >= MIN_SUBSCRIPTION_INTERVAL
                            && now >= base.saturating_add(meta.interval_secs as i64)
                    })
                    .map(|meta| meta.name.clone())
                    .collect()
            };
            for name in due {
                if let Err(error) = scheduler.update_subscription_now(&name) {
                    if error.code != "ECONFLICT" {
                        eprintln!(
                            "ordonnanzd: scheduled subscription update failed: {}",
                            redact(&error.message)
                        );
                    }
                }
            }
        }
    });
    spawn_termination_cleanup(Arc::clone(&backend), socket.clone(), args.watch_stdin);
    if !args.watch_stdin {
        println!("ordonnanzd: control socket {}", socket.display());
    }
    serve_control_socket(&socket, backend)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_routed_url_test_uses_the_matching_group_and_refuses_a_blocked_target() {
        use ordonnanz_route::balancer::{Balancer, Membership, Strategy};

        let members = vec!["east".to_string(), "west".to_string()];
        let group = Balancer::compile(
            &members,
            Membership::Members(&members),
            Strategy::RoundRobin,
            None,
        )
        .expect("group");
        let router = ordonnanz_route::Router::compile(
            &[ordonnanz_route::Rule::new("reject").with_suffixes(&["blocked.example"])],
            "pool",
        )
        .expect("router");
        let outbounds = members
            .into_iter()
            .map(|tag| {
                let connector = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
                    udp_mode: Default::default(),
                    server: format!("{tag}.example"),
                    port: 443,
                    uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
                    flow: None,
                    encryption: None,
                    tls: None,
                    xhttp: None,
                    post_quantum: Default::default(),
                    mark: None,
                });
                (tag, connector)
            })
            .collect();
        let runtime = runtime_from_parts(
            router,
            PipelineConfig::default(),
            outbounds,
            [("pool".into(), group)].into(),
            None,
        )
        .expect("runtime");
        let snapshot = runtime.snapshot();
        let settings = SettingsDocument::default();
        let mut request: TestRequest = serde_json::from_value(serde_json::json!({
            "kind": "latency", "url": "https://target.example/"
        }))
        .expect("request");
        let first = select_test_connector(&snapshot, &request, &settings)
            .expect("selection")
            .expect("first");
        let second = select_test_connector(&snapshot, &request, &settings)
            .expect("selection")
            .expect("second");
        assert_eq!(first.server(), "east.example");
        assert_eq!(second.server(), "west.example");
        request.url = Some("https://blocked.example/".into());
        assert_eq!(
            select_test_connector(&snapshot, &request, &settings).expect_err("blocked"),
            "The test destination is blocked by the routing policy.",
        );
    }

    #[test]
    fn status_reports_running_core_identity() {
        let dir = std::env::temp_dir().join(format!(
            "ordonnanz-core-identity-{}-test",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend =
            ControlBackend::open(dir.clone(), dir.join("state"), None, false, false, None).unwrap();
        let status = backend.status().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(status.version, running_core_identity().0);
        assert_eq!(status.binary_bytes, running_core_identity().1);
        assert!(status.binary_bytes > 0);
    }

    #[test]
    fn windows_packet_failure_only_overrides_live_active_status() {
        let active = StatusResponse {
            state: "active".into(),
            resolver: Some("captured-local".into()),
            bytes_up: 123,
            ..StatusResponse::default()
        };
        assert_eq!(windows_packet_status(active.clone(), false).state, "active");
        let failure = windows_packet_status(active.clone(), true);
        assert_eq!(failure.state, "error");
        assert!(failure.resolver.is_none());
        assert_eq!(failure.bytes_up, 123);
        assert!(failure.last_exit_reason.unwrap().contains("reconnect"));
        for state in ["starting", "stopping", "idle", "error"] {
            let mut status = active.clone();
            status.state = state.into();
            status.last_exit_reason = Some("previous".into());
            let reported = windows_packet_status(status, true);
            assert_eq!(reported.state, state);
            assert_eq!(reported.last_exit_reason.as_deref(), Some("previous"));
        }
    }

    fn backend_with_work_profile(dir: &Path) -> ControlBackend {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("work.ordn"),
            r#"{
            "config_version":1,
            "outbounds":[{"type":"vless","tag":"mock","server":"127.0.0.1","server_port":9,
                "uuid":"00112233-4455-6677-8899-aabbccddeeff","encryption":"none"}],
            "dns":{"servers":[{"tag":"test","address":"udp://127.0.0.1:53"}],"final":"test"},
            "route":{"final":"mock"}
        }"#,
        )
        .unwrap();
        ControlBackend::open(
            dir.to_path_buf(),
            dir.join("state"),
            None,
            false,
            false,
            None,
        )
        .unwrap()
    }

    #[test]
    fn recovery_endpoints_report_preflight_and_reject_unknown_tokens() {
        let dir =
            std::env::temp_dir().join(format!("ordonnanz-recovery-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = ControlBackend::open(
            dir.join("profiles"),
            dir.join("state"),
            None,
            false,
            false,
            None,
        )
        .unwrap();
        let status = backend.recovery_status().unwrap();
        assert!(status.report.is_none());
        let preflight = backend
            .recovery_preflight(RecoveryPreflightRequest {
                mode: Some(RecoveryMode::LocalProxy),
                profile: None,
            })
            .unwrap();
        assert_eq!(preflight.mode, RecoveryMode::LocalProxy);
        assert_eq!(preflight.platform, current_platform());
        let diagnosed = backend
            .recovery_diagnose(RecoveryPreflightRequest::default())
            .unwrap();
        assert!(!diagnosed.findings.iter().any(|finding| {
            finding.scenario == ordonnanz_control::recovery::RecoveryScenario::LocalSigningRequired
        }));
        let error = backend
            .recovery_confirm(RecoveryConfirmRequest {
                token: "missing".to_string(),
                scenario: ordonnanz_control::recovery::RecoveryScenario::WindowsPort53Conflict,
            })
            .unwrap_err();
        assert_eq!(error.code, "EINVAL");
        let live = backend.status().unwrap();
        assert!(live.recovery.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn emergency_recovery_records_logs_and_events() {
        let dir =
            std::env::temp_dir().join(format!("ordonnanz-recovery-events-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = ControlBackend::open(
            dir.join("profiles"),
            dir.join("state"),
            None,
            false,
            false,
            None,
        )
        .unwrap();
        let response = backend
            .down(DownRequest {
                force: Some(true),
                reconcile: Some(true),
            })
            .unwrap();
        assert_eq!(response.state, "idle");
        {
            let state = backend.lock();
            assert!(
                state
                    .events
                    .iter()
                    .any(|event| event.kind == "recovery_emergency_started")
            );
            assert!(
                state
                    .events
                    .iter()
                    .any(|event| event.kind == "recovery_emergency_finished")
            );
            assert!(
                state
                    .logs
                    .iter()
                    .any(|entry| { entry.message.contains("emergency recovery:") })
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn optimizer_mode_prepares_direct_only_without_a_profile_or_vpn_server() {
        let dir = std::env::temp_dir().join(format!("ordonnanz-optimizer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = ControlBackend::open(
            dir.join("profiles"),
            dir.join("state"),
            None,
            false,
            false,
            None,
        )
        .unwrap();
        let mut settings = backend.settings().unwrap().settings;
        settings.connection.mode = "optimizer".to_string();
        backend.update_settings(settings.clone()).unwrap();

        let prepared = backend
            .prepare_up(&UpRequest {
                profile: None,
                wait: Some(false),
                ..UpRequest::default()
            })
            .unwrap();
        assert!(prepared.direct_only);
        assert_eq!(prepared.name, "optimizer");
        assert!(prepared.outbound.is_none());
        assert!(prepared.profile_path.is_none());
        let route = prepared
            .runtime
            .snapshot()
            .route(&ordonnanz_route::Query::domain(
                "example.com",
                443,
                ordonnanz_route::Network::Tcp,
            ));
        assert_eq!(route.outbound, ordonnanz_config::DIRECT_OUTBOUND);
        assert!(prepared.dns.servers.iter().all(|server| matches!(
            server.detour.as_deref(),
            None | Some(ordonnanz_config::DIRECT_OUTBOUND)
        )));

        settings.connection.kill_switch = true;
        let error = backend
            .update_settings(settings)
            .expect_err("kill switch must not combine with optimizer mode");
        assert!(error.message.contains("Optimizer only"));

        let capabilities = backend.settings_capabilities().unwrap().capabilities;
        assert!(capabilities.iter().any(|capability| {
            capability.key == "connection.optimizer" && !capability.supported
        }));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn selected_profile_does_not_import_unrelated_profiles_during_connect() {
        let dir = std::env::temp_dir().join(format!("ordonnanz-prepare-{}", std::process::id()));
        let backend = backend_with_work_profile(&dir);
        for index in 0..150 {
            std::fs::copy(
                dir.join("work.ordn"),
                dir.join(format!("other-{index}.ordn")),
            )
            .unwrap();
        }
        let prepared = backend
            .prepare_up(&UpRequest {
                profile: Some("work".into()),
                wait: Some(false),
                ..UpRequest::default()
            })
            .unwrap();
        let count = backend.lock().profiles.profiles().count();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(prepared.name, "work");
        assert_eq!(count, 1);
    }

    #[test]
    fn cancelled_worker_cannot_replace_a_new_attempt_for_the_same_profile() {
        let dir = std::env::temp_dir().join(format!("ordonnanz-attempt-{}", std::process::id()));
        let backend = backend_with_work_profile(&dir);
        let request = || UpRequest {
            profile: Some("work".into()),
            wait: Some(false),
            ..UpRequest::default()
        };
        let stale = backend.prepare_up(&request()).unwrap();
        let (_, first) = backend.mark_starting("work", false).unwrap();
        assert_eq!(backend.up(request()).unwrap().state, "starting");
        assert!(
            backend
                .up(UpRequest {
                    profile: Some("other".into()),
                    wait: Some(false),
                    ..UpRequest::default()
                })
                .is_err()
        );
        backend
            .down(DownRequest {
                force: Some(true),
                reconcile: None,
            })
            .unwrap();
        let (_, second) = backend.mark_starting("work", false).unwrap();
        let before = backend.lock().logs.len();
        backend.report_startup(second, "resolver");
        backend.report_startup(second, "resolver");
        backend.report_startup(first, "proxy");
        {
            let state = backend.lock();
            let logs = &state.logs[before..];
            assert_eq!(logs.len(), 1);
            assert!(
                logs[0]
                    .message
                    .starts_with("connection startup: preparing took ")
            );
            assert!(logs[0].message.ends_with(" ms, next=resolver"));
        }
        assert_eq!(
            backend.status().unwrap().startup_stage.as_deref(),
            Some("resolver")
        );
        assert!(backend.activate_prepared(stale, first, false).is_err());
        assert_eq!(backend.status().unwrap().state, "starting");
        assert_eq!(backend.lock().attempt, second);
        backend
            .down(DownRequest {
                force: Some(true),
                reconcile: None,
            })
            .unwrap();
        assert!(backend.lock().logs.iter().any(|entry| {
            entry
                .message
                .starts_with("connection startup: resolver took ")
                && entry.message.ends_with(" ms, next=cancelled")
        }));
        assert_eq!(backend.status().unwrap().startup_stage, None);
        assert_eq!(backend.status().unwrap().state, "idle");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_cleanup_blocks_reactivation_until_recovery() {
        let dir = std::env::temp_dir().join(format!("ordonnanz-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let backend =
            ControlBackend::open(dir.clone(), dir.join("state"), None, false, false, None).unwrap();
        backend.lock().cleanup_pending = true;
        assert_eq!(
            backend
                .up(UpRequest {
                    profile: None,
                    wait: None,
                    ..UpRequest::default()
                })
                .unwrap_err()
                .code,
            "EBUSY"
        );
        assert!(
            backend
                .update_settings(SettingsDocument::default())
                .is_err()
        );
        assert_eq!(
            backend
                .down(DownRequest {
                    force: Some(true),
                    reconcile: None
                })
                .unwrap()
                .state,
            "idle"
        );
        assert!(!backend.lock().cleanup_pending);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cleanup_retries_rejected_reconciliation_before_reporting_idle() {
        use ordonnanz_ipc::{RejectReason, Reply, Request, Response, decode, encode_reply};
        use ordonnanz_platform::helper_client::{receive_message, send_reply};
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("ordonnanz-mac-stop-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("fixture directory");
        let socket = dir.join("helper.sock");
        let listener = UnixListener::bind(&socket).expect("fixture helper socket");
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("first recovery connection");
            let (body, _) = receive_message(&stream).unwrap().unwrap();
            let request = decode(&body, 0).expect("decode reconciliation");
            assert!(matches!(request.request, Request::ReconcileOwnedState));
            let reply = encode_reply(&Reply::new(
                request.snapshot,
                Response::Rejected {
                    reason: RejectReason::Invalid {
                        detail: "temporary DNS preferences error".into(),
                    },
                },
            ))
            .unwrap();
            send_reply(&mut stream, &reply, None).expect("send rejected recovery outcome");

            let (mut stream, _) = listener.accept().expect("retry recovery connection");
            let (body, _) = receive_message(&stream).unwrap().unwrap();
            let request = decode(&body, 0).expect("decode reconciliation retry");
            assert!(matches!(request.request, Request::ReconcileOwnedState));
            let reply = encode_reply(&Reply::new(request.snapshot, Response::Ok)).unwrap();
            send_reply(&mut stream, &reply, None).expect("send recovery outcome");

            let (body, _) = receive_message(&stream).unwrap().unwrap();
            let request = decode(&body, 0).expect("decode DNS cache flush");
            assert!(matches!(request.request, Request::FlushDnsCache));
            let reply = encode_reply(&Reply::new(request.snapshot, Response::Ok)).unwrap();
            send_reply(&mut stream, &reply, None).expect("send flush outcome");
        });
        let template = UpArgs {
            helper_socket: socket,
            state_dir: None,
            interface: "utun".into(),
            profile: None,
            server: None,
            mtu: 1500,
            probe_dns: None,
            probe_stun: None,
            probe_canary: None,
            canary_domain: "example.test".into(),
            probe_timeout_secs: 1,
        };
        let backend = ControlBackend::open(
            dir.clone(),
            dir.join("state"),
            Some(template),
            false,
            false,
            None,
        )
        .expect("backend");
        {
            let mut state = backend.lock();
            state.settings.connection.mode = "tun".into();
            state.status.state = "stopping".into();
        }
        backend.record_tunnel_cleanup_pending();
        assert_eq!(
            backend
                .down(DownRequest {
                    force: None,
                    reconcile: None
                })
                .unwrap_err()
                .code,
            "ETUNNELCLEANUP"
        );
        {
            let state = backend.lock();
            assert!(state.cleanup_pending);
            assert_eq!(state.status.state, "stopping");
        }
        assert_eq!(
            backend
                .up(UpRequest {
                    profile: None,
                    wait: None,
                    ..UpRequest::default()
                })
                .unwrap_err()
                .code,
            "EBUSY"
        );
        backend.health_tick();
        assert!(!backend.lock().cleanup_pending);
        let recovered = backend.status().unwrap();
        assert_eq!(recovered.state, "idle");
        assert_eq!(
            recovered.last_exit_reason.as_deref(),
            Some("Tunnel cleanup confirmed after automatic recovery")
        );
        worker.join().expect("helper worker");
        std::fs::remove_dir_all(dir).expect("remove fixture");
    }

    #[test]
    fn interrupted_transitions_recover_without_reactivating_a_profile() {
        let dir = std::env::temp_dir().join(format!("ordonnanz-transition-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let open = || {
            ControlBackend::open(dir.clone(), dir.join("state"), None, false, false, None).unwrap()
        };
        for phase in ["starting", "stopping"] {
            let backend = open();
            {
                let mut state = backend.lock();
                state.status.state = phase.into();
                state.status.profile = Some("work".into());
                backend.persist(&state).unwrap();
            }
            drop(backend);
            let status = open().status().unwrap();
            assert_eq!(status.state, "idle");
            assert!(status.profile.is_none());
            assert!(status.last_exit_reason.unwrap().contains("interrupted"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn gaming_latency_result_cannot_cross_vpn_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let backend = ControlBackend::open(
            dir.path().to_owned(),
            dir.path().join("state"),
            None,
            false,
            false,
            None,
        )
        .unwrap();
        backend.lock().status.state = "active".into();
        let job = backend
            .create_test(TestRequest {
                kind: "latency".into(),
                url: Some("https://service.example/".into()),
                profile: None,
                network_path: None,
                timeout_secs: None,
                services: Vec::new(),
            })
            .unwrap();
        {
            let mut state = backend.lock();
            let attempt = state.attempt;
            let stored = state.test_jobs.iter_mut().find(|j| j.id == job.id).unwrap();
            assert_eq!(stored.connection_attempt, Some(attempt));
            stored.status = "running".into();
            state.attempt += 1;
        }
        finish_test_job(
            &backend,
            job.id,
            TestOutcome::pass(TestResultView {
                latency_ms: Some(23),
                ..Default::default()
            }),
        );
        let result = backend.test_job(job.id).unwrap();
        assert_eq!(result.status, "unknown");
        assert!(result.result.is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn gaming_domains_before_tun_require_explicit_consent_and_respect_kill_switch() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            ControlBackend::open(
                dir.path().to_owned(),
                dir.path().join("state"),
                None,
                false,
                false,
                None,
            )
            .unwrap()
        };
        let change = |backend: &ControlBackend, token: &str, action: &str| {
            backend.gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: None,
                download: Some(ordonnanz_control::daemon::DownloadChoice {
                    token: token.into(),
                    action: action.into(),
                }),
                preference: None,
                custom_app: None,
                traffic_priority: None,
                auto_categories: None,
                pause_updates: None,
                enabled: false,
            }))
        };
        let backend = open();
        let status = backend.gaming(None).unwrap();
        let row = status["domain_routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["host"] == "steamcontent.com")
            .unwrap();
        assert_eq!(row["enabled"], false);
        assert_eq!(row["subdomains"], true);
        let token = row["token"].as_str().unwrap().to_owned();
        assert!(change(&backend, &token, "compare").is_err());
        change(&backend, &token, "domain_direct").unwrap();
        assert!(
            backend.gaming(None).unwrap()["domain_routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["enabled"] == true)
        );
        drop(backend);
        let backend = open();
        let restored = backend.gaming(None).unwrap();
        let row = restored["domain_routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["host"] == "steamcontent.com")
            .unwrap();
        assert_eq!(row["enabled"], true);
        assert_eq!(
            restored["optimizer_direct_domains"],
            serde_json::json!([{"host": "steamcontent.com", "subdomains": true}])
        );
        let minimal: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/configs/valid/minimal.json"
        ))
        .unwrap();
        backend
            .apply_configuration(
                ApplyRequest {
                    config: minimal,
                    dry_run: false,
                },
                true,
            )
            .unwrap();
        assert!(
            backend.lock().applied_config.as_ref().unwrap()["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| {
                    rule["outbound"] == "direct"
                        && rule["domain_suffix"] == serde_json::json!(["steamcontent.com"])
                })
        );
        let token = row["token"].as_str().unwrap().to_owned();
        change(&backend, &token, "domain_remove").unwrap();
        assert_eq!(
            backend.gaming(None).unwrap()["optimizer_direct_domains"],
            serde_json::json!([])
        );
        assert!(
            !backend.lock().applied_config.as_ref().unwrap()["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| {
                    rule["outbound"] == "direct"
                        && rule["domain_suffix"] == serde_json::json!(["steamcontent.com"])
                })
        );
        backend.lock().settings.connection.kill_switch = true;
        assert!(change(&backend, &token, "domain_direct").is_err());
        assert!(backend.gaming(None).unwrap()["domain_routes"].is_null());
    }

    #[test]
    fn custom_apps_persist_and_validate_routes_and_rules() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            ControlBackend::open(
                dir.path().to_owned(),
                dir.path().join("state"),
                None,
                false,
                false,
                None,
            )
            .unwrap()
        };
        let change = |backend: &ControlBackend, action: CustomAppAction| {
            backend.gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: None,
                download: None,
                enabled: false,
                preference: None,
                custom_app: Some(action),
                traffic_priority: None,
                auto_categories: None,
                pause_updates: None,
            }))
        };
        let backend = open();
        assert!(
            change(
                &backend,
                CustomAppAction {
                    action: "save".into(),
                    id: None,
                    name: Some("My Tool".into()),
                    process: None,
                    route: Some(CustomAppRoute::Observe),
                    destination: None,
                }
            )
            .is_err(),
            "an executable is required"
        );
        let created = change(
            &backend,
            CustomAppAction {
                action: "save".into(),
                id: None,
                name: Some("My Tool".into()),
                process: Some(r"C:\Tools\MyTool.EXE".into()),
                route: Some(CustomAppRoute::Observe),
                destination: None,
            },
        )
        .unwrap();
        let title = created["titles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|title| title["id"] == "custom:My Tool")
            .unwrap();
        assert_eq!(title["process"], "mytool");
        assert_eq!(title["route"], "observe");
        assert!(title.get("group").is_none());
        assert_eq!(title["native"], true);
        assert_eq!(
            backend.lock().custom_apps["custom:My Tool"].process,
            "mytool"
        );
        assert!(
            change(
                &backend,
                CustomAppAction {
                    action: "save".into(),
                    id: None,
                    name: Some("My Tool".into()),
                    process: Some("other.exe".into()),
                    route: None,
                    destination: None,
                }
            )
            .is_err(),
            "duplicate names are refused"
        );
        assert!(
            change(
                &backend,
                CustomAppAction {
                    action: "add_rule".into(),
                    id: Some("custom:My Tool".into()),
                    name: None,
                    process: None,
                    route: Some(CustomAppRoute::Observe),
                    destination: Some("cdn.example.com".into()),
                }
            )
            .is_err(),
            "destination rules require direct or VPN"
        );
        let with_rule = change(
            &backend,
            CustomAppAction {
                action: "add_rule".into(),
                id: Some("custom:My Tool".into()),
                name: None,
                process: None,
                route: Some(CustomAppRoute::Direct),
                destination: Some("CDN.Example.com.".into()),
            },
        )
        .unwrap();
        let title = with_rule["titles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|title| title["id"] == "custom:My Tool")
            .unwrap();
        assert_eq!(title["rules"][0]["destination"], "cdn.example.com");
        assert_eq!(title["rules"][0]["route"], "direct");
        let updated = change(
            &backend,
            CustomAppAction {
                action: "save".into(),
                id: Some("custom:My Tool".into()),
                name: Some("Renamed".into()),
                process: None,
                route: Some(CustomAppRoute::Vpn),
                destination: None,
            },
        )
        .unwrap();
        let title = updated["titles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|title| title["id"] == "custom:My Tool")
            .unwrap();
        assert_eq!(title["name"], "Renamed");
        assert_eq!(title["route"], "vpn");
        drop(backend);
        let reopened = open();
        let app = reopened.lock().custom_apps["custom:My Tool"].clone();
        assert_eq!(app.name, "Renamed");
        assert_eq!(app.process, "mytool");
        assert_eq!(app.route, CustomAppRoute::Vpn);
        assert_eq!(app.rules.len(), 1);
        change(
            &reopened,
            CustomAppAction {
                action: "remove_rule".into(),
                id: Some("custom:My Tool".into()),
                name: None,
                process: None,
                route: None,
                destination: Some("cdn.example.com".into()),
            },
        )
        .unwrap();
        change(
            &reopened,
            CustomAppAction {
                action: "remove".into(),
                id: Some("custom:My Tool".into()),
                name: None,
                process: None,
                route: None,
                destination: None,
            },
        )
        .unwrap();
        assert!(reopened.lock().custom_apps.is_empty());
    }

    #[test]
    fn traffic_type_priorities_validate_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            ControlBackend::open(
                dir.path().to_owned(),
                dir.path().join("state"),
                None,
                false,
                false,
                None,
            )
            .unwrap()
        };
        let set = |backend: &ControlBackend, traffic_priority: TrafficPrioritySettings| {
            backend.gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: None,
                download: None,
                enabled: false,
                preference: None,
                custom_app: None,
                traffic_priority: Some(traffic_priority),
                auto_categories: None,
                pause_updates: None,
            }))
        };
        let backend = open();
        let status = backend.gaming(None).unwrap();
        assert_eq!(
            status["traffic_priority"],
            serde_json::json!({
                "downloads": true,
                "downloads_over_apps": false,
                "video": true,
                "media": true,
            })
        );
        assert!(
            set(
                &backend,
                TrafficPrioritySettings {
                    downloads: false,
                    downloads_over_apps: true,
                    video: true,
                    media: true,
                }
            )
            .is_err(),
            "downloads above apps requires download priority"
        );
        let changed = set(
            &backend,
            TrafficPrioritySettings {
                downloads: true,
                downloads_over_apps: true,
                video: false,
                media: true,
            },
        )
        .unwrap();
        assert_eq!(
            changed["traffic_priority"],
            serde_json::json!({
                "downloads": true,
                "downloads_over_apps": true,
                "video": false,
                "media": true,
            })
        );
        drop(backend);
        let reopened = open();
        assert_eq!(
            reopened.gaming(None).unwrap()["traffic_priority"],
            serde_json::json!({
                "downloads": true,
                "downloads_over_apps": true,
                "video": false,
                "media": true,
            })
        );
    }

    #[test]
    fn custom_auto_categories_validate_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            ControlBackend::open(
                dir.path().to_owned(),
                dir.path().join("state"),
                None,
                false,
                false,
                None,
            )
            .unwrap()
        };
        let categories = |backend: &ControlBackend, auto_categories: Vec<&str>| {
            backend.gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: None,
                download: None,
                enabled: false,
                preference: None,
                custom_app: None,
                traffic_priority: None,
                auto_categories: Some(auto_categories.into_iter().map(str::to_string).collect()),
                pause_updates: None,
            }))
        };
        let backend = open();
        let initial = backend.gaming(None).unwrap();
        assert_eq!(
            initial["auto_categories"],
            serde_json::json!(["ai", "communication", "development", "social", "streaming"])
        );
        assert!(
            categories(&backend, vec!["unknown"]).is_err(),
            "unknown categories are rejected"
        );
        let changed =
            categories(&backend, vec!["streaming", "communication", "streaming"]).unwrap();
        assert_eq!(
            changed["auto_categories"],
            serde_json::json!(["communication", "streaming"])
        );
        let profile = backend
            .gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: Some(ordonnanz_control::daemon::OptimizerProfile::CustomAuto),
                download: None,
                enabled: false,
                preference: None,
                custom_app: None,
                traffic_priority: None,
                auto_categories: None,
                pause_updates: None,
            }))
            .unwrap();
        assert_eq!(profile["profile"], "custom_auto");
        drop(backend);
        let reopened = open();
        let status = reopened.gaming(None).unwrap();
        assert_eq!(status["profile"], "custom_auto");
        assert_eq!(
            status["auto_categories"],
            serde_json::json!(["communication", "streaming"])
        );
    }

    #[test]
    fn optimizer_direct_rules_are_restored_on_apply_and_removed_with_optimizer() {
        let dir = tempfile::tempdir().unwrap();
        let backend = ControlBackend::open(
            dir.path().to_owned(),
            dir.path().join("state"),
            None,
            false,
            false,
            None,
        )
        .unwrap();
        backend.lock().optimizer_direct_domains = BTreeSet::from([
            "steamcontent.com".to_string(),
            "store.steampowered.com".to_string(),
        ]);
        let minimal: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/configs/valid/minimal.json"
        ))
        .unwrap();
        backend
            .apply_configuration(
                ApplyRequest {
                    config: minimal,
                    dry_run: false,
                },
                true,
            )
            .unwrap();
        let applied = backend.lock().applied_config.clone().unwrap();
        let rules = applied["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|rule| {
            rule["outbound"] == "direct"
                && rule["domain_suffix"] == serde_json::json!(["steamcontent.com"])
        }));
        assert!(rules.iter().any(|rule| {
            rule["outbound"] == "direct"
                && rule["domain"] == serde_json::json!(["store.steampowered.com"])
        }));

        let mut removed = applied.clone();
        removed["route"]["rules"] = serde_json::json!([]);
        backend
            .apply_configuration(
                ApplyRequest {
                    config: removed,
                    dry_run: false,
                },
                true,
            )
            .unwrap();
        let restored = backend.lock().applied_config.clone().unwrap();
        assert_eq!(restored["route"]["rules"].as_array().unwrap().len(), 2);

        let mut cleaned = restored;
        assert!(remove_optimizer_direct_rules(
            &mut cleaned,
            "steamcontent.com"
        ));
        assert!(!remove_optimizer_direct_rules(
            &mut cleaned,
            "steamcontent.com"
        ));
        let remaining = cleaned["route"]["rules"].as_array().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0]["domain"],
            serde_json::json!(["store.steampowered.com"])
        );
    }

    #[test]
    fn gaming_preferences_survive_restart_and_remain_independent() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            ControlBackend::open(
                dir.path().to_owned(),
                dir.path().join("state"),
                None,
                false,
                false,
                None,
            )
            .unwrap()
        };
        let backend = open();
        let save = |id: &str, region: &str, ping: u32| {
            backend.gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: None,
                download: None,
                enabled: false,
                custom_app: None,
                traffic_priority: None,
                auto_categories: None,
                pause_updates: None,
                preference: Some(ordonnanz_control::daemon::GamePreference {
                    id: id.into(),
                    region: region.into(),
                    ping_ms: Some(ping),
                    priority: true,
                    always_priority: false,
                }),
            }))
        };
        assert!(save("unknown", "EU", 10).is_err());
        assert!(save("poe2", "EU", 60001).is_err());
        assert_eq!(save("poe2", "EU", 41).unwrap()["enabled"], true);
        save("siege", "Custom", 59).unwrap();
        save("custom:Local title", "West", 20).unwrap();
        save("telegram", "", 0).unwrap();
        let before = backend.gaming(None).unwrap();
        assert_eq!(before["profile"], "auto");
        assert!(
            before["titles"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "whatsapp" && t["group"] == "communication")
        );
        let changed = backend
            .gaming(Some(ordonnanz_control::daemon::GamingOptions {
                load_geo: None,
                profile: Some(ordonnanz_control::daemon::OptimizerProfile::Custom),
                enabled: false,
                preference: None,
                custom_app: None,
                traffic_priority: None,
                auto_categories: None,
                pause_updates: None,
                download: None,
            }))
            .unwrap();
        assert_eq!(changed["enabled"], true);
        assert_eq!(changed["profile"], "custom");
        drop(backend);
        let reopened = open();
        assert_eq!(reopened.gaming(None).unwrap()["profile"], "custom");
        let state = reopened.lock();
        assert!(state.game_preferences["telegram"].priority);
        assert_eq!(state.game_preferences["poe2"].ping_ms, Some(41));
        assert_eq!(state.game_preferences["siege"].region, "Custom");
        assert!(!state.game_preferences["custom:Local title"].priority);
    }

    #[test]
    fn always_priority_saves_only_known_non_game_titles_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            ControlBackend::open(
                dir.path().to_owned(),
                dir.path().join("state"),
                None,
                false,
                false,
                None,
            )
            .unwrap()
        };
        let backend = open();
        let save = |id: &str, always_priority: bool| {
            backend
                .gaming(Some(ordonnanz_control::daemon::GamingOptions {
                    load_geo: None,
                    profile: None,
                    download: None,
                    enabled: false,
                    custom_app: None,
                    traffic_priority: None,
                    auto_categories: None,
                    pause_updates: None,
                    preference: Some(ordonnanz_control::daemon::GamePreference {
                        id: id.into(),
                        region: String::new(),
                        ping_ms: None,
                        priority: false,
                        always_priority,
                    }),
                }))
                .unwrap();
        };
        for id in ["telegram", "poe2", "lan", "custom:Local title"] {
            save(id, true);
        }
        {
            let state = backend.lock();
            assert!(state.game_preferences["telegram"].always_priority);
            assert!(!state.game_preferences["poe2"].always_priority);
            assert!(!state.game_preferences["lan"].always_priority);
            assert!(!state.game_preferences["custom:Local title"].always_priority);
        }
        drop(backend);
        let reopened = open();
        assert!(
            reopened.lock().game_preferences["telegram"].always_priority,
            "always priority must be persisted"
        );
    }

    #[test]
    fn applying_a_route_without_the_country_bypass_clears_its_dns_override() {
        let dir = tempfile::tempdir().expect("profile directory");
        let backend = backend_with_work_profile(dir.path());
        let config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("work.ordn")).expect("profile file"),
        )
        .expect("profile JSON");
        backend.lock().bypass_route = Some(RouteConfig {
            rules: vec![ordonnanz_config::RouteRule {
                outbound: Some("direct".into()),
                geoip: vec!["geoip-cn".into()],
                ..Default::default()
            }],
            ..Default::default()
        });

        let preview = backend
            .apply_configuration(
                ApplyRequest {
                    config: config.clone(),
                    dry_run: true,
                },
                true,
            )
            .expect("preview without the bypass");
        assert!(preview.valid);
        assert!(backend.lock().bypass_route.is_some());

        let outcome = backend
            .apply_configuration(
                ApplyRequest {
                    config,
                    dry_run: false,
                },
                true,
            )
            .expect("apply without the bypass");
        assert!(outcome.applied);
        assert!(backend.lock().bypass_route.is_none());
    }

    #[test]
    fn startup_migrates_persisted_iran_bypass_route_with_ir_suffix() {
        let dir =
            std::env::temp_dir().join(format!("ordonnanz-iran-migration-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend =
            ControlBackend::open(dir.clone(), dir.join("state"), None, false, false, None).unwrap();
        {
            let mut state = backend.lock();
            state.bypass_route = Some(RouteConfig {
                rules: vec![ordonnanz_config::RouteRule {
                    outbound: Some("direct".to_string()),
                    geosite: vec!["geosite-ir".to_string()],
                    geoip: vec!["geoip-ir".to_string()],
                    ..ordonnanz_config::RouteRule::default()
                }],
                final_outbound: Some("proxy".to_string()),
                ..RouteConfig::default()
            });
            state.applied_config = Some(serde_json::json!({
                "route": {
                    "rules": [{
                        "outbound": "direct",
                        "geosite": ["geosite-ir"],
                        "geoip": ["geoip-ir"]
                    }],
                    "final": "proxy"
                }
            }));
            backend.persist(&state).unwrap();
        }
        drop(backend);
        let reopened =
            ControlBackend::open(dir.clone(), dir.join("state"), None, false, false, None).unwrap();
        let state = reopened.lock();
        assert_eq!(
            state.bypass_route.as_ref().unwrap().rules[0].domain_suffix,
            vec![".ir".to_string()]
        );
        let applied = state.applied_config.as_ref().unwrap();
        assert_eq!(
            applied["route"]["rules"][0]["domain_suffix"],
            serde_json::json!([".ir"])
        );
        drop(state);
        drop(reopened);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reconnect_backoff_and_tunnel_error_hints_are_actionable() {
        assert_eq!(reconnect_backoff(0), Duration::from_secs(1));
        assert_eq!(reconnect_backoff(3), Duration::from_secs(4));
        assert_eq!(reconnect_backoff(9), Duration::from_secs(15));
        assert!(
            macos_tunnel_error_hint("helper permission denied: authorize the helper")
                .contains("Permissions")
        );
        assert!(
            macos_tunnel_error_hint("cannot resolve outbound server example.net").contains("DNS")
        );
        assert!(macos_tunnel_error_hint("no default route").contains("network"));
        assert!(macos_tunnel_error_hint("pfctl: syntax error").contains("firewall"));
        let error = DaemonError::new("ETUNNEL", "helper unavailable", Some("retry"), 3);
        assert_eq!(
            connection_failure_detail(&error),
            "helper unavailable — retry"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn reconnect_waiting_preserves_the_budget_and_cancelled_workers_cannot_report_failure() {
        let dir =
            std::env::temp_dir().join(format!("ordonnanz-reconnect-budget-{}", std::process::id()));
        let backend = backend_with_work_profile(&dir);
        let pending = PendingReconnect {
            profile: "work".into(),
            reason: "network changed".into(),
            attempts: MAX_AUTO_RECONNECT_ATTEMPTS - 1,
            next_attempt: Instant::now(),
            waiting_offline: false,
            network_failures: 0,
            recovery_chain: "reconnect-test".into(),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            endpoints: None,
        };
        backend.lock_reconnect().pending = Some(pending.clone());
        let (_, attempt) = backend.mark_starting("work", false).unwrap();
        let waiting = DaemonError::new("ENETWAIT", "waiting for the VPN server", None, 3);
        for _ in 0..8 {
            backend.reconnect_failed(&pending, attempt, &waiting);
        }
        {
            let control = backend.lock_reconnect();
            let active = control.pending.as_ref().unwrap();
            assert_eq!(active.attempts, pending.attempts);
            assert_eq!(active.network_failures, 8);
            assert!(active.next_attempt > Instant::now());
        }
        assert!(
            backend
                .status()
                .unwrap()
                .last_exit_reason
                .unwrap()
                .contains("checking again")
        );

        backend
            .down(DownRequest {
                force: Some(true),
                reconcile: None,
            })
            .unwrap();
        let (_, new_attempt) = backend.mark_starting("work", false).unwrap();
        backend.lock_reconnect().pending = Some(pending.clone());
        let failure = DaemonError::new("ETUNNEL", "old tunnel setup failed", None, 3);
        backend.reconnect_failed(&pending, attempt, &failure);
        let cancelled = DaemonError::new("ECANCELLED", "Connection cancelled", None, 1);
        backend.reconnect_failed(&pending, new_attempt, &cancelled);
        let status = backend.status().unwrap();
        assert_eq!(status.state, "starting");
        assert!(status.last_exit_reason.is_none());
        assert_eq!(
            backend.lock_reconnect().pending.as_ref().unwrap().attempts,
            pending.attempts
        );
        drop(backend);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn reconnect_recovery_skips_network_wait_and_records_helper_failures() {
        let dir = std::env::temp_dir().join(format!(
            "ordonnanz-reconnect-recovery-{}",
            std::process::id()
        ));
        let backend = backend_with_work_profile(&dir);
        let pending = PendingReconnect {
            profile: "work".into(),
            reason: "network changed".into(),
            attempts: 1,
            next_attempt: Instant::now(),
            waiting_offline: false,
            network_failures: 0,
            recovery_chain: "reconnect-test".into(),
            endpoints: None,
        };
        for code in ["ENETWAIT", "ECONFIG", "EBUSY"] {
            let error = DaemonError::new(code, "reconnect could not start", None, 1);
            assert!(!backend.recover_reconnect_failure(&pending, 7, &error));
            assert!(backend.lock_recovery().latest_report().is_none());
        }
        let error = DaemonError::new("ETUNNEL", "helper unavailable", None, 3);
        assert!(!backend.recover_reconnect_failure(&pending, 7, &error));
        assert!(backend.lock_recovery().latest_report().is_some());
        drop(backend);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn reconnect_can_be_disabled_after_an_interruption_or_during_retry() {
        let dir =
            std::env::temp_dir().join(format!("ordonnanz-reconnect-toggle-{}", std::process::id()));
        let backend = backend_with_work_profile(&dir);
        let attempt = {
            let mut state = backend.lock();
            assert!(state.settings.connection.reconnect_on_network_change);
            state.settings.connection.reconnect_on_network_change = false;
            state.status.state = "active".into();
            state.status.profile = Some("work".into());
            state.attempt
        };
        backend.begin_auto_reconnect("work", "network interrupted", attempt);
        assert!(backend.lock_reconnect().pending.is_none());
        assert!(
            backend
                .status()
                .unwrap()
                .last_exit_reason
                .unwrap()
                .contains("reconnect is off")
        );

        {
            let mut state = backend.lock();
            state.settings.connection.reconnect_on_network_change = true;
            state.status.state = "active".into();
        }
        backend.begin_auto_reconnect("work", "network interrupted", attempt);
        assert_eq!(backend.status().unwrap().reconnect_pending, Some(true));
        backend
            .lock()
            .settings
            .connection
            .reconnect_on_network_change = false;
        backend.health_tick();
        assert!(backend.lock_reconnect().pending.is_none());
        assert!(
            backend
                .status()
                .unwrap()
                .last_exit_reason
                .unwrap()
                .contains("reconnect is off")
        );
        drop(backend);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guarded_recovery_keeps_the_pinned_endpoint_for_the_original_hostname() {
        let dir =
            std::env::temp_dir().join(format!("ordonnanz-reconnect-guard-{}", std::process::id()));
        let backend = backend_with_work_profile(&dir);
        let path = dir.join("work.ordn");
        let profile = std::fs::read_to_string(&path)
            .unwrap()
            .replace(r#""server":"127.0.0.1""#, r#""server":"example.invalid""#);
        std::fs::write(path, profile).unwrap();
        let prepared = backend
            .prepare_up(&UpRequest {
                profile: Some("work".into()),
                wait: Some(true),
                ..UpRequest::default()
            })
            .unwrap();
        let pinned = "192.0.2.1:9".parse().unwrap();
        assert!(
            prepared
                .runtime
                .pin_transport_outbounds(&[("mock", pinned)].into(), None)
        );
        let attempt = {
            let mut state = backend.lock();
            state.status.state = "active".into();
            state.status.profile = Some("work".into());
            state.settings.connection.kill_switch = true;
            state.runtime = Some(Arc::new(prepared.runtime));
            state.attempt
        };
        backend.begin_auto_reconnect("work", "network interrupted", attempt);
        assert_eq!(
            backend
                .lock_reconnect()
                .pending
                .as_ref()
                .unwrap()
                .endpoints
                .as_ref()
                .unwrap(),
            &[(("example.invalid".to_owned(), 9), pinned)].into()
        );

        drop(backend);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn protected_switch_retry_uses_the_prepared_endpoint_without_reopening_dns() {
        let dir = std::env::temp_dir().join(format!("ordonnanz-swap-{}", std::process::id()));
        let backend = backend_with_work_profile(&dir);
        let path = dir.join("work.ordn");
        let profile = std::fs::read_to_string(&path)
            .unwrap()
            .replace(r#""server":"127.0.0.1""#, r#""server":"example.invalid""#);
        std::fs::write(path, profile).unwrap();
        let request = UpRequest {
            profile: Some("work".into()),
            wait: Some(true),
            ..UpRequest::default()
        };
        let mut prepared = backend.prepare_up(&request).unwrap();
        let mut state = backend.lock();
        state.profile_switch_guard = true;
        drop(state);
        assert!(backend.prepare_protected_switch(&mut prepared).is_err());

        let address = "192.0.2.1:9".parse().unwrap();
        backend
            .lock()
            .switch_endpoints
            .insert(("example.invalid".into(), 9), address);
        backend.prepare_protected_switch(&mut prepared).unwrap();
        assert_eq!(
            prepared.switch_endpoints.unwrap(),
            [(("example.invalid".into(), 9), address)].into()
        );
        drop(backend);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stun_speed_request_is_a_valid_padded_binding_request() {
        let request = stun_speed_request(7, DEFAULT_UDP_STUN_PAYLOAD_BYTES);
        assert_eq!(request.len(), DEFAULT_UDP_STUN_PAYLOAD_BYTES);
        assert_eq!(&request[0..2], &[0x00, 0x01]);
        assert_eq!(&request[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        let message_len = usize::from(u16::from_be_bytes([request[2], request[3]]));
        assert_eq!(20 + message_len, request.len());
        assert_eq!(message_len % 4, 0);
    }

    #[test]
    fn app_attribution_capability_is_reported_honestly() {
        let capabilities = settings_capabilities(false, false, 0);
        let capability = capabilities
            .iter()
            .find(|capability| capability.key == "visibility.app_attribution")
            .expect("attribution capability is present");
        assert_eq!(
            capability.supported,
            ordonnanz_platform::attribution::attribution_supported()
        );
        assert_eq!(
            capability.supported,
            cfg!(any(
                target_os = "macos",
                target_os = "linux",
                target_os = "windows"
            ))
        );
        let lower = capability.detail.to_ascii_lowercase();
        assert!(lower.contains("unknown app"));
        assert!(lower.contains("best-effort") || lower.contains("not available"));
        for secret_word in ["password", "private key", "token", "secret", "/opt/example"] {
            assert!(
                !lower.contains(secret_word),
                "capability detail must not carry secret or local identity material: {}",
                capability.detail
            );
        }
    }

    pub(super) fn test_control_outbound() -> OutboundConfig {
        OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "203.0.113.10".to_string(),
            port: 443,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        })
    }

    #[tokio::test]
    async fn url_test_explains_unsupported_tls_fingerprint_without_echoing_it() {
        let OutboundConfig::Vless(mut outbound) = test_control_outbound() else {
            panic!("expected VLESS fixture");
        };
        let fingerprint = "synthetic-private-value";
        outbound.tls = Some(ordonnanz_client_core::outbound::TlsClientSettings::new(
            "example.invalid".into(),
            Some(fingerprint.into()),
            None,
        ));
        let request = TestRequest {
            kind: "url".into(),
            url: Some("https://example.invalid/".into()),
            profile: None,
            network_path: None,
            timeout_secs: None,
            services: Vec::new(),
        };
        let result = run_network_test(
            &request,
            None,
            Some(&OutboundConfig::Vless(outbound)),
            &SettingsDocument::default(),
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        )
        .await;
        assert_eq!(result.status, "unknown");
        assert!(
            result.detail().contains("TLS fingerprint"),
            "unexpected detail: {}",
            result.detail()
        );
        assert!(!result.detail().contains(fingerprint));
    }

    #[tokio::test]
    async fn gaming_latency_includes_connector_and_header_wait_only_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut outbound = test_control_outbound();
        outbound.pin_server(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            stream
                .write_all(b"\x00\x00HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n")
                .await
                .unwrap();
        });
        let mut stage = "test";
        let outcome = perform_http_test(
            "http://example.invalid/",
            "GET",
            Some(&outbound),
            &mut stage,
        )
        .await;
        server.await.unwrap();
        let r = outcome.result.unwrap();
        assert_eq!(r.tls_ms, None);
        assert!(r.response_ms.unwrap() >= 15);
        assert_eq!(
            r.connect_ms.unwrap() + r.response_ms.unwrap(),
            r.latency_ms.unwrap()
        );
    }

    #[tokio::test]
    async fn network_test_timeout_distinguishes_http_headers_from_download_body() {
        for (kind, expected) in [
            ("url", "waiting for HTTP response headers"),
            ("tcp_download", "receiving the download body"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind profile server");
            let address = listener.local_addr().expect("profile server address");
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept profile stream");
                let mut header_tail = [0; 4];
                loop {
                    header_tail.rotate_left(1);
                    header_tail[3] = stream.read_u8().await.expect("read request");
                    if &header_tail == b"\r\n\r\n" {
                        break;
                    }
                }
                if kind == "tcp_download" {
                    stream
                        .write_all(b"\x00\x00HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx")
                        .await
                        .expect("write incomplete download");
                }
                std::future::pending::<()>().await;
            });
            let mut outbound = test_control_outbound();
            outbound.pin_server(address);
            let request = TestRequest {
                kind: kind.into(),
                url: Some("http://example.invalid/".into()),
                profile: None,
                network_path: None,
                timeout_secs: None,
                services: Vec::new(),
            };
            let result = run_network_test(
                &request,
                None,
                Some(&outbound),
                &SettingsDocument::default(),
                Duration::from_secs(1),
                Arc::new(AtomicBool::new(false)),
            )
            .await;
            server.abort();
            assert_eq!(result.status, "unknown");
            assert_eq!(
                result.detail(),
                format!("Network test timed out after 1 s while {expected}.")
            );
        }
    }

    #[tokio::test]
    async fn tcp_speed_tests_attempt_https_through_the_profile() {
        for kind in ["tcp_download", "tcp_upload"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind profile server");
            let mut outbound = test_control_outbound();
            outbound.pin_server(listener.local_addr().expect("profile server address"));
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept profile connection");
                let mut header = vec![0; 23 + "speed.cloudflare.com".len()];
                stream
                    .read_exact(&mut header)
                    .await
                    .expect("read VLESS request");
                assert_eq!(&header[19..21], &443_u16.to_be_bytes());
                assert_eq!(&header[23..], b"speed.cloudflare.com");
                assert_eq!(stream.read_u8().await.expect("read TLS record type"), 22);
            });
            let request = TestRequest {
                kind: kind.into(),
                url: None,
                profile: None,
                network_path: None,
                timeout_secs: None,
                services: Vec::new(),
            };
            let outcome = run_network_test(
                &request,
                None,
                Some(&outbound),
                &SettingsDocument::default(),
                Duration::from_secs(5),
                Arc::new(AtomicBool::new(false)),
            )
            .await;
            tokio::time::timeout(Duration::from_secs(1), server)
                .await
                .expect("profile fixture completed")
                .expect("verify tunneled TLS request");
            assert_eq!(outcome.status, "unknown");
            assert!(outcome.detail().contains("HTTPS handshake"));
        }
    }

    #[tokio::test]
    async fn tcp_speed_checks_pass_with_one_small_http_response() {
        for kind in ["tcp_download", "tcp_upload"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind profile server");
            let mut outbound = test_control_outbound();
            outbound.pin_server(listener.local_addr().expect("profile server address"));
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept profile connection");
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await.expect("read request headers"));
                }
                if kind == "tcp_upload" {
                    let head = String::from_utf8_lossy(&header);
                    assert_eq!(header_content_length(&head), Some(4096));
                    let mut body = [0; 4096];
                    stream.read_exact(&mut body).await.expect("read upload");
                    stream
                        .write_all(b"\x00\x00HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .expect("confirm upload");
                } else {
                    stream
                        .write_all(b"\x00\x00HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody")
                        .await
                        .expect("send download sample");
                }
            });
            let request = TestRequest {
                kind: kind.into(),
                url: Some("http://example.invalid/".into()),
                profile: None,
                network_path: None,
                timeout_secs: None,
                services: Vec::new(),
            };
            let outcome = run_network_test(
                &request,
                None,
                Some(&outbound),
                &SettingsDocument::default(),
                Duration::from_secs(3),
                Arc::new(AtomicBool::new(false)),
            )
            .await;
            assert_eq!(outcome.status, "pass", "{}", outcome.detail());
            server.await.expect("verify TCP fixture");
        }
    }

    #[tokio::test]
    async fn udp_speed_checks_pass_with_one_matching_reply_out_of_three_probes() {
        for (kind, echo) in [
            ("udp_download", false),
            ("udp_upload", false),
            ("udp_download", true),
            ("udp_upload", true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind profile server");
            let mut outbound = test_control_outbound();
            outbound.pin_server(listener.local_addr().expect("profile server address"));
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept UDP association");
                let host = if echo {
                    "example.invalid"
                } else {
                    DEFAULT_UDP_STUN_HOST
                };
                let mut header = vec![0; 23 + host.len()];
                stream
                    .read_exact(&mut header)
                    .await
                    .expect("read VLESS header");
                let mut probe = Vec::new();
                for _ in 0..3 {
                    let len = stream.read_u16().await.expect("read datagram length");
                    probe.resize(usize::from(len), 0);
                    stream.read_exact(&mut probe).await.expect("read UDP probe");
                }
                if !echo {
                    probe.truncate(20);
                    probe[..4].copy_from_slice(&[0x01, 0x01, 0, 0]);
                }
                stream
                    .write_all(&[0, 0])
                    .await
                    .expect("send VLESS response");
                stream
                    .write_u16(1)
                    .await
                    .expect("send unrelated reply length");
                stream.write_u8(0xff).await.expect("send unrelated reply");
                stream
                    .write_u16(probe.len() as u16)
                    .await
                    .expect("send reply length");
                stream
                    .write_all(&probe)
                    .await
                    .expect("send one matching reply");
                assert_eq!(
                    stream
                        .read_u8()
                        .await
                        .expect_err("association should close")
                        .kind(),
                    std::io::ErrorKind::UnexpectedEof,
                );
            });
            let request = TestRequest {
                kind: kind.into(),
                url: echo.then(|| "udp://example.invalid:9999".into()),
                profile: None,
                network_path: None,
                timeout_secs: None,
                services: Vec::new(),
            };
            let outcome = run_network_test(
                &request,
                None,
                Some(&outbound),
                &SettingsDocument::default(),
                Duration::from_millis(1500),
                Arc::new(AtomicBool::new(false)),
            )
            .await;
            assert_eq!(outcome.status, "pass", "{}", outcome.detail());
            let bytes = if echo || kind == "udp_upload" {
                1024
            } else {
                20
            };
            assert!(
                outcome
                    .detail()
                    .contains(&format!("one verified reply, {bytes} B"))
            );
            server.await.expect("verify UDP fixture");
        }
    }

    #[test]
    fn linux_tunnel_marks_control_outbound_only_when_the_tunnel_is_active() {
        let mut active = test_control_outbound();
        mark_tunnel_outbound(&mut active, true);
        #[cfg(target_os = "linux")]
        assert_eq!(active.mark(), Some(TRANSPORT_MARK));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(active.mark(), None);

        let mut inactive = test_control_outbound();
        mark_tunnel_outbound(&mut inactive, false);
        assert_eq!(inactive.mark(), None);
    }

    #[test]
    fn tun_resource_settings_default_validate_and_reach_the_stack() {
        let mut settings = SettingsDocument {
            connection: serde_json::from_str(r#"{"mtu":1420}"#).expect("older settings"),
            ..SettingsDocument::default()
        };
        assert_eq!(settings.connection.macos_tun_dns_timeout_secs, 5);
        settings.connection.macos_tun_dns_timeout_secs = 0;
        assert!(validate_settings(&settings).is_err());
        settings.connection.macos_tun_dns_timeout_secs = 3;
        let defaults = tun_config(&settings);
        assert!(defaults.adaptive_jitter);
        assert_eq!(defaults.stream_buffer_mib, 4);
        assert_eq!(defaults.priority, Default::default());
        for interval in [0, 1, 2, 3, 4, 5, 255] {
            settings.connection.tun_priority.normal_interval = interval;
            assert_eq!(
                validate_settings(&settings).is_ok(),
                matches!(interval, 1 | 2 | 4)
            );
        }
        settings.connection.tun_priority = serde_json::from_str(
            r#"{"order":"download_upload_playback","strength":"moderate","normal_interval":2}"#,
        )
        .unwrap();
        assert!(
            serde_json::from_str::<ordonnanz_core::priority::TunPriority>(
                r#"{"order":"upload_upload_playback"}"#
            )
            .is_err()
        );
        for mib in [0, 1, 4, 8, 16, 2, u16::MAX] {
            settings.connection.tun_stream_buffer_mib = mib;
            assert_eq!(
                validate_settings(&settings).is_ok(),
                matches!(mib, 0 | 1 | 4 | 8 | 16)
            );
        }
        settings.connection.tun_stream_buffer_mib = 8;
        settings.connection.tun_adaptive_jitter = false;
        assert_eq!(
            (
                defaults.tcp_buffer,
                defaults.tcp_queue_chunks,
                defaults.poll_interval_ms
            ),
            (65536, 32, 10)
        );
        for (buffer, queue, interval, valid) in [
            (16, 4, 20, true),
            (32, 8, 5, true),
            (64, 16, 10, true),
            (0, 4, 10, false),
            (128, 4, 10, false),
            (32, 0, 10, false),
            (32, 64, 10, false),
            (32, 8, 0, false),
            (32, 8, 50, false),
        ] {
            settings.connection.tun_tcp_buffer_kib = buffer;
            settings.connection.tun_tcp_queue_chunks = queue;
            settings.connection.tun_poll_interval_ms = interval;
            assert_eq!(validate_settings(&settings).is_ok(), valid);
            if valid {
                let saved = serde_json::to_string(&settings).expect("save");
                let config = tun_config(&serde_json::from_str(&saved).expect("restore"));
                assert_eq!(config.tcp_buffer, usize::from(buffer) * 1024);
                assert_eq!(config.tcp_queue_chunks, usize::from(queue));
                assert_eq!(config.poll_interval_ms, u64::from(interval));
                assert_eq!(config.stream_buffer_mib, 8);
                assert_eq!(config.priority, settings.connection.tun_priority);
                assert!(!config.adaptive_jitter);
            }
        }
    }

    #[test]
    fn system_theme_pack_is_accepted_and_unknown_pack_is_rejected() {
        let mut settings = SettingsDocument::default();
        settings.appearance.theme_pack = "system".to_string();
        settings.appearance.appearance = "system".to_string();
        assert!(validate_settings(&settings).is_ok());
        settings.appearance.theme_pack = "unknown".to_string();
        assert!(validate_settings(&settings).is_err());
    }

    #[test]
    fn linux_profile_capability_reports_app_managed_profiles_honestly() {
        let no_helper = linux_profile_capability(2, false);
        assert_eq!(no_helper.key, "connection.linux_profile");
        assert!(!no_helper.supported);
        if cfg!(target_os = "linux") {
            assert!(no_helper.detail.contains("helper/TUN is not configured"));
            assert!(no_helper.detail.contains("app-managed by ordonnanz"));
            assert!(no_helper.detail.contains("NetworkManager VPN menus"));
        } else {
            assert!(no_helper.detail.contains("only available on Linux"));
        }

        let no_profiles = linux_profile_capability(0, true);
        assert!(!no_profiles.supported);
        if cfg!(target_os = "linux") {
            assert!(
                no_profiles
                    .detail
                    .contains("No ordonnanz profiles are configured")
            );
            assert!(
                no_profiles
                    .detail
                    .contains("do not appear in NetworkManager VPN menus")
            );
        } else {
            assert!(no_profiles.detail.contains("only available on Linux"));
        }

        let ready = linux_profile_capability(3, true);
        assert_eq!(ready.supported, cfg!(target_os = "linux"));
        if cfg!(target_os = "linux") {
            assert!(
                ready
                    .detail
                    .contains("3 app-managed Linux profile(s) ready")
            );
            assert!(ready.detail.contains("managed by ordonnanz"));
            assert!(
                ready
                    .detail
                    .contains("do not appear in GNOME/KDE NetworkManager VPN menus")
            );
            assert!(
                ready
                    .detail
                    .contains("no NetworkManager plugin is installed")
            );
        } else {
            assert!(ready.detail.contains("only available on Linux"));
        }
        for capability in [&no_helper, &no_profiles, &ready] {
            let lower = capability.detail.to_ascii_lowercase();
            for secret_word in [
                "password",
                "uuid",
                "private key",
                "token",
                "subscription url",
            ] {
                assert!(
                    !lower.contains(secret_word),
                    "capability detail must not carry secret material: {}",
                    capability.detail
                );
            }
        }
    }

    #[test]
    fn dns_catalog_gates_iranian_presets_and_keeps_ipv6_on_the_remote_path() {
        let iran = |option: &DnsResolverOptionView| {
            option.scope == "local" && option.address == "udp://178.22.122.100:53"
        };
        let google_v6 =
            |option: &DnsResolverOptionView| option.address == "udp://[2001:4860:4860::8888]:53";
        let ordinary = dns_resolver_options(false, false);
        assert!(!ordinary.iter().any(iran));
        assert!(
            ordinary.iter().any(|option| {
                google_v6(option) && option.scope == "remote" && !option.available
            })
        );
        let with_iran = dns_resolver_options(true, true);
        assert!(with_iran.iter().any(iran));
        assert!(
            with_iran.iter().any(|option| {
                google_v6(option) && option.scope == "remote" && option.available
            })
        );
        assert!(
            !with_iran
                .iter()
                .any(|option| google_v6(option) && option.scope == "local")
        );
    }

    #[test]
    fn dns_preference_validation_and_options_reflect_udp_capability() {
        let tcp_only = dns_resolver_options(false, false);
        let udp_disabled = tcp_only
            .iter()
            .find(|option| option.scope == "remote" && option.id == "cloudflare-udp")
            .expect("udp remote option");
        assert!(!udp_disabled.available);
        assert!(
            udp_disabled
                .note
                .as_deref()
                .unwrap_or_default()
                .contains("cannot carry UDP DNS")
        );
        let doh = tcp_only
            .iter()
            .find(|option| option.scope == "remote" && option.id == "cloudflare-doh")
            .expect("doh option");
        assert!(doh.available);
        let local = tcp_only
            .iter()
            .find(|option| option.scope == "local" && option.id == "quad9-udp")
            .expect("local option");
        assert!(local.available);

        assert!(normalize_remote_dns_preference("auto", false).is_ok());
        assert!(normalize_remote_dns_preference("cloudflare-dot", false).is_ok());
        assert!(normalize_local_dns_preference("google-udp").is_ok());
        assert!(
            normalize_remote_dns_preference("cloudflare-udp", false)
                .expect_err("UDP remote refused for a TCP-only profile")
                .contains("cannot carry")
        );
        assert!(normalize_remote_dns_preference("cloudflare-udp", true).is_ok());
        assert!(normalize_remote_dns_preference("missing", true).is_err());
        assert!(normalize_local_dns_preference("missing").is_err());
        assert!(["remote", "local"].iter().all(|scope| {
            tcp_only
                .iter()
                .any(|option| option.scope == *scope && option.id == "custom" && option.available)
        }));

        let mut pipeline = PipelineConfig {
            servers: vec![Server {
                tag: "public-cloudflare-doh".to_string(),
                address: "https://cloudflare-dns.com/dns-query".to_string(),
                detour: Some("proxy".to_string()),
            }],
            final_server: Some("public-cloudflare-doh".to_string()),
            ..PipelineConfig::default()
        };
        ordonnanz_dns::apply_dns_preferences(
            &mut pipeline,
            &DnsPreferences {
                remote: "google-doh".to_string(),
                local: "cloudflare-udp".to_string(),
            },
            false,
        )
        .expect("applies preferences");
        assert_eq!(pipeline.final_server.as_deref(), Some("remote-selected"));
        let local_tag = dns_local_server_tag(&pipeline.servers);
        let remote_tag = dns_remote_server_tag(&pipeline.servers, pipeline.final_server.as_deref());
        assert_eq!(local_tag.as_deref(), Some("local"));
        assert_eq!(remote_tag.as_deref(), Some("remote-selected"));
        let views = dns_server_views(&pipeline.servers);
        assert!(
            views
                .iter()
                .any(|server| server.tag == "local" && server.path == "local")
        );
        assert!(
            views
                .iter()
                .any(|server| server.tag == "remote-selected" && server.path == "tunnel")
        );
    }
}
