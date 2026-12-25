//! The HTTP control API, its store, and the generated OpenAPI document.
//!
//! Invariants: handlers are the source of truth for the OpenAPI artifact, every endpoint uses
//! one error envelope, and a client secret is never returned by the API.
//!
//! The store is excluded from the Android target: the server is not a mobile artifact, and
//! bundled SQLite would demand a cross C toolchain for a build that never runs a server.

#[cfg(not(target_os = "android"))]
pub mod accounting;
#[cfg(not(target_os = "android"))]
pub mod api;
#[cfg(not(target_os = "android"))]
pub mod audit;
#[cfg(not(target_os = "android"))]
pub mod auth;
#[cfg(not(target_os = "android"))]
pub mod backup;
#[cfg(not(target_os = "android"))]
mod backup_crypto;
#[cfg(not(target_os = "android"))]
pub mod catalog;
#[cfg(not(target_os = "android"))]
pub mod clients;
#[cfg(not(target_os = "android"))]
pub mod daemon;
#[cfg(not(target_os = "android"))]
pub mod discovery;
#[cfg(not(target_os = "android"))]
pub mod generations;
#[cfg(not(target_os = "android"))]
pub mod inbounds;
#[cfg(not(target_os = "android"))]
pub mod knowledge;
#[cfg(not(target_os = "android"))]
pub mod measurement;
#[cfg(not(target_os = "android"))]
pub mod policy;
#[cfg(not(target_os = "android"))]
pub mod rate;
#[cfg(not(target_os = "android"))]
pub mod recovery;
#[cfg(not(target_os = "android"))]
pub mod resources;
#[cfg(not(target_os = "android"))]
pub mod restore;
#[cfg(not(target_os = "android"))]
pub mod scoring;
#[cfg(not(target_os = "android"))]
pub mod server_policy;
#[cfg(not(target_os = "android"))]
pub mod sessions;
#[cfg(not(target_os = "android"))]
pub mod store;
#[cfg(not(target_os = "android"))]
pub mod subscription;
#[cfg(not(target_os = "android"))]
mod transport;

#[cfg(not(target_os = "android"))]
pub use accounting::{
    AccountingError, AccountingWindow, ExportQuery, SeriesPoint, export, prune_before,
    record_sample, record_usage, timestamp_utc,
};
#[cfg(not(target_os = "android"))]
pub use api::{
    AppState, ClientStatsView, ControlApi, InboundStatsView, OnlineClientView, Stats, router,
};
#[cfg(not(target_os = "android"))]
pub use audit::{AuditEntry, AuditError};
#[cfg(not(target_os = "android"))]
pub use auth::{AuthError, Scope, TokenRecord};
#[cfg(not(target_os = "android"))]
pub use backup::{BackupReport, backup};
#[cfg(not(target_os = "android"))]
pub use catalog::{
    CatalogError, Confidence, Coverage, EndpointProto, EndpointRecord, ResolverRecord,
    ResolverRole, SeedReport, bundle_version, coverage, list_resolvers, load_seed, seed_bundled,
};
#[cfg(not(target_os = "android"))]
pub use clients::{Client, ClientError};
#[cfg(not(target_os = "android"))]
pub use daemon::{
    AppUsageView, AppearanceSettings, ApplyRequest, ApplyResponse, BalancerGroupView,
    BalancerHealth, BalancerOutboundView, BalancerSelectionView, BalancerStatusResponse,
    BalancerStrategyView, BypassCatalogResponse, BypassJobView, BypassPresetView,
    BypassResolveRequest, BypassResolveResponse, BypassRuleSetView, CapabilityView, CheckRequest,
    CheckResponse, ComponentProcessView, ConnectionSettings, ConnectionView, ConnectionsResponse,
    ConnectionsSummary, CreateSubscriptionRequest, DaemonBackend, DaemonClient, DaemonClientError,
    DaemonError, DaemonStream, DetectedAppView, DiagnosticView, DnsEndpointProbeView,
    DnsFlushResponse, DnsPreferencesRequest, DnsProbeRequest, DnsProbeResponse, DnsQueryRequest,
    DnsQueryResponse, DnsResolverOptionView, DnsRuleView, DnsServerView, DnsStatusResponse,
    DownRequest, EncryptedSettingsBackup, EventEntry, ExportResponse, FlowAppView, FlowAttribution,
    FlowByteTotals, FlowDecision, FlowDecisionCounts, FlowIngress, FlowSessionBytes, FlowState,
    FormatProfileRequest, FormatProfileResponse, GpuMonitoringView, ImportFromClientRequest,
    ImportFromClientResponse, ImportRequest, ImportResponse, ImportSourceProfileView,
    ImportSourceView, ImportSourcesResponse, ImportedClientProfileView, IntegrationsSettings,
    LocaleSettings, LogEntry, LoggingSettings, LossView, NetworkAddressView, NetworkConflictView,
    NetworkDnsView, NetworkInterfaceView, NetworkMapResponse, NetworkProxyView, NetworkRouteView,
    OrphanCleanupAction, OrphanCleanupRequest, OrphanCleanupResponse, OrphanFindingView,
    OutboundTestRequest, OutboundTestResponse, ProbeRequest, ProbeResponse, ProfileGroupRequest,
    ProfileGroupView, ProfileGroupsResponse, ProfileView, ProxyStatusResponse, RouteResolveQuery,
    RouteResolveResponse, RouteTraceBalancerView, RouteTraceMatchView, RouteTraceResponse,
    RoutingConfigResponse, RoutingLogEntry, SettingsBackup, SettingsBackupDocument,
    SettingsBackupRequest, SettingsCapabilitiesResponse, SettingsDocument, SettingsResponse,
    SettingsRestoreRequest, ShortcutPlatform, ShortcutsSettings, StatusResponse, StorageFileView,
    StorageLocationView, StorageMonitoringView, SubscriptionCancelResponse, SubscriptionFilters,
    SubscriptionListResponse, SubscriptionSettings, SubscriptionUpdateResponse, SubscriptionView,
    SystemMonitoringResponse, TestingSettings, TrafficSample, TrafficSnapshot, UpRequest,
    UpdateProfileRequest, UpdateSubscriptionRequest, UpdatesSettings, WindowSettings,
    control_endpoint, control_endpoint_available, default_shortcut_bindings,
    default_shortcut_bindings_for, is_valid_shortcut_chord, is_valid_shortcut_key,
    serve_control_socket, unix_control_endpoint, windows_pipe_path, windows_pipe_scope,
};
#[cfg(not(target_os = "android"))]
pub use discovery::{
    DiscoveryError, DiscoveryRecord, DiscoverySource, ObservationRow, normalize, observations_for,
    parse_dhcp_option6, parse_dhcpv6_option, parse_resolv_conf, record_observations,
};
#[cfg(not(target_os = "android"))]
pub use generations::{Generation, GenerationError};
#[cfg(not(target_os = "android"))]
pub use inbounds::{Inbound, InboundError};
#[cfg(not(target_os = "android"))]
pub use knowledge::{
    KbConfidence, KbKind, KbRecord, KbSeedReport, KnowledgeError, get_record, insert_record,
    list_records, search_records,
};
#[cfg(not(target_os = "android"))]
pub use measurement::{
    MeasurementError, MeasurementEvidence, MeasurementReport, ProbeSample, measure,
};
#[cfg(not(target_os = "android"))]
pub use policy::{
    DestinationClass, FirewallState, PolicyError, PolicyMode, PolicyResolution, PolicyRule,
    PolicyTable, ResolverClass, default_destination_classes, list_rules, resolve_class, set_rule,
};
#[cfg(not(target_os = "android"))]
pub use rate::RateLimiter;
#[cfg(not(target_os = "android"))]
pub use resources::{MIN_OPEN_FILE_LIMIT, raise_open_file_limit};
#[cfg(not(target_os = "android"))]
pub use restore::{RestoreReport, restore};
#[cfg(not(target_os = "android"))]
pub use scoring::{
    Ecs, Hysteresis, Observation, RankedResolver, SWITCH_INTERVAL_SECS, SWITCH_MARGIN, SWITCH_WINS,
    ScoringError, Switch, rank, score, should_switch,
};
#[cfg(not(target_os = "android"))]
pub use server_policy::{
    RoutingAction, RoutingBalancer, RoutingBurstProbe, RoutingEgress, RoutingLeastLoad,
    RoutingNetwork, RoutingObservatory, RoutingOutbound, RoutingOutboundCost, RoutingOutboundKind,
    RoutingPolicy, RoutingRule, RoutingStrategy, SavedRoutingPolicy, ServerPolicyError,
    StoredRoutingPolicy,
};
#[cfg(not(target_os = "android"))]
pub use sessions::{
    REMEMBER_TTL_SECONDS, SESSION_TTL_SECONDS, Session, SessionError, active_count, cookie_value,
};
#[cfg(not(target_os = "android"))]
pub use store::{Database, SCHEMA_VERSION, StoreError};
#[cfg(not(target_os = "android"))]
pub use subscription::{LinkFormat, LinkProtocol, Subscription, SubscriptionEntry};

/// Render the committed OpenAPI document.
///
/// # Errors
///
/// Returns a serialization error only if the generated document cannot be rendered as JSON,
/// which would be a bug in the generator.
#[cfg(not(target_os = "android"))]
pub fn openapi_json() -> Result<String, serde_json::Error> {
    use utoipa::OpenApi as _;
    use utoipa::openapi::RefOr;
    use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};

    let mut document = ControlApi::openapi();
    document
        .components
        .get_or_insert_with(Default::default)
        .security_schemes
        .insert(
            "bearer_auth".to_string(),
            RefOr::T(SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("opaque")
                    .build(),
            )),
        );

    let mut rendered = document.to_pretty_json()?;
    rendered.push('\n');
    Ok(rendered)
}
