//! The local daemon control socket API (`X-04`/daemon lifecycle).
//!
//! Unix socket at `$XDG_RUNTIME_DIR/ordonnanz/control.sock` (mode `0600`) or an owner-ACL
//! Windows named pipe, HTTP/1.1 with JSON bodies under `/v1`. Unix rejects any peer whose
//! kernel-reported uid differs from its own effective uid; Windows pipe listeners apply an
//! owner-only DACL and verify the client user SID before accepting a stream. Every error uses
//! one envelope with a CLI exit code. The backend trait keeps transport, authentication and
//! schema here while the daemon owns state.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::transport::ControlStream;
pub use crate::transport::{
    control_endpoint, unix_control_endpoint, windows_pipe_path, windows_pipe_scope,
};

use ordonnanz_observe::FlowSpan;
pub use ordonnanz_observe::{FlowAppView, FlowAttribution, FlowDecision, FlowIngress, FlowState};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Version prefix for every route.
pub const API_PREFIX: &str = "/v1";
/// Maximum accepted HTTP request bytes.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Exit code for a daemon unavailable client error (`EX_UNAVAILABLE`).
pub const EXIT_UNAVAILABLE: i32 = 69;
/// Exit code for missing privilege or denied local peer (`EX_NOPERM`).
pub const EXIT_NOPERM: i32 = 77;
/// Exit code for invalid configuration (`EX_CONFIG`).
pub const EXIT_CONFIG: i32 = 78;

/// One API error with its stable code, hint and CLI exit status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonError {
    /// Stable machine code such as `EPRIV` or `ECONFIG`.
    pub code: String,
    /// One-line message.
    pub message: String,
    /// Optional actionable hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Exit status the CLI should return.
    pub exit: i32,
}

impl DaemonError {
    /// Build an error with an explicit code, message and exit status.
    pub fn new(code: &str, message: impl Into<String>, hint: Option<&str>, exit: i32) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            hint: hint.map(str::to_string),
            exit,
        }
    }

    /// Invalid request arguments.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("EINVAL", message, None, 64)
    }

    /// Missing resource such as a profile.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("ENOENT", message, None, 1)
    }

    /// Invalid configuration document.
    pub fn config(message: impl Into<String>) -> Self {
        Self::new("ECONFIG", message, None, EXIT_CONFIG)
    }

    /// HTTP status matching the error code.
    pub fn status_code(&self) -> u16 {
        match self.code.as_str() {
            "EPRIV" => 403,
            "ENOENT" => 404,
            "ECONFLICT" => 409,
            _ => 400,
        }
    }
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for DaemonError {}

/// Error envelope used by every endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    /// The failure.
    pub error: DaemonError,
}

/// Effective policy for managed outbound key exchange.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PostQuantumPolicy {
    /// Prefer hybrid exchange and retain legacy connections with a warning.
    #[default]
    Warn,
    /// Admit managed connections only after confirmed hybrid exchange.
    Require,
}

/// Key establishment observed on the managed path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PostQuantumKeyExchange {
    /// Confirmed hybrid key establishment.
    Hybrid,
    /// A conventional public-key exchange.
    Classical,
    /// Long-lived symmetric credential without a public-key exchange.
    SymmetricPsk,
    /// The connection has no encrypted key exchange.
    None,
    /// Evidence is pending, unavailable or mixed.
    #[default]
    Unknown,
}

/// Peer authentication observed independently of key establishment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PostQuantumAuthentication {
    /// Confirmed post-quantum peer authentication.
    PostQuantum,
    /// A verified conventional public-key proof.
    Classical,
    /// The peer proved possession of a long-lived shared key.
    SymmetricPsk,
    /// The connection supplies no cryptographic server authentication.
    None,
    /// Evidence is pending, unavailable or mixed.
    #[default]
    Unknown,
}

/// Sanitized post-quantum status for an active managed connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PostQuantumStatus {
    /// Key establishment as observed for the managed route.
    pub key_exchange: PostQuantumKeyExchange,
    /// How the peer proved its identity, independent of key exchange.
    pub authentication: PostQuantumAuthentication,
    /// Canonical protocol name when the route has one.
    pub protocol: Option<String>,
    /// Whether a hybrid offer resulted in a classical exchange, when observed.
    pub downgraded: Option<bool>,
    /// Policy applied when activating this connection.
    pub policy: PostQuantumPolicy,
}

/// A non-blocking DNS finding from the last connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartupDnsWarning {
    /// The local resolver did not supply a usable answer for the startup check.
    NoUsableAnswer,
    /// The main resolver check passed, but some optional names got no usable answer.
    SomeNamesUnresolved,
    /// A known public test name returned a local or reserved address.
    UnexpectedAddress,
}

/// Current daemon state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StatusResponse {
    /// Lifecycle state: `idle`, `starting`, `active`, `stopping` or `error`.
    pub state: String,
    /// Current startup operation, present only while the daemon is starting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_stage: Option<String>,
    /// The daemon intends to resume the interrupted tunnel automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_pending: Option<bool>,
    /// The firewall is held for an in-progress or failed profile switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_switch_guard: Option<bool>,
    /// Active profile name, when any.
    pub profile: Option<String>,
    /// Unix seconds when the current state began.
    pub since: Option<i64>,
    /// Bytes uploaded in the current connection session (reset on each connect).
    pub bytes_up: u64,
    /// Bytes downloaded in the current connection session (reset on each connect).
    pub bytes_down: u64,
    /// Route breakdown for the current or most recently ended connection session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_bytes_by_decision: Option<FlowSessionBytes>,
    /// Cumulative bytes uploaded across every connection session.
    #[serde(default)]
    pub lifetime_bytes_up: u64,
    /// Cumulative bytes downloaded across every connection session.
    #[serde(default)]
    pub lifetime_bytes_down: u64,
    /// Local resolver identity, when bound.
    pub resolver: Option<String>,
    /// DNS issue observed at startup for the active tunnel, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_dns_warning: Option<StartupDnsWarning>,
    /// Why the last run ended, when it did.
    pub last_exit_reason: Option<String>,
    /// Most recently connected profile name, retained after disconnect and restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_profile: Option<String>,
    /// Active runtime configuration generation.
    pub generation: u64,
    /// Number of currently open local-proxy connections.
    #[serde(default)]
    pub active_connections: u64,
    /// Last authenticated TLS negotiation for each observed outbound in the active session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_negotiations: Vec<OutboundTlsStatus>,
    /// Sanitized key establishment and authentication for the active managed path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum: Option<PostQuantumStatus>,
    /// Semantic version reported by the running core build, including a promoted live worker.
    #[serde(default)]
    pub version: String,
    /// Size in bytes of the active core executable, including a promoted live worker.
    #[serde(default)]
    pub binary_bytes: u64,
    /// Compact summary of the latest Auto Recovery round, when one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<crate::recovery::RecoveryStateView>,
}

/// Key exchange observed for an outbound TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TlsKeyExchangeStatus {
    /// Classical X25519.
    Classical,
    /// Hybrid X25519 and ML-KEM-768.
    Hybrid,
}

/// Evidence from the last successful TLS handshake on a named outbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OutboundTlsStatus {
    /// Outbound name in the active profile.
    pub outbound: String,
    /// The authenticated key exchange selected by the peer.
    pub key_exchange: TlsKeyExchangeStatus,
    /// Whether REALITY ML-DSA-65 authentication also verified.
    pub reality_pqv_verified: bool,
}

/// `POST /v1/up` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpRequest {
    /// Profile name to activate; omitted keeps the current or only profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Whether to wait for the final state. `false` returns `starting` immediately and
    /// finishes activation in the background; omitted or `true` waits for `active`/error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<bool>,
    /// Opt in to Auto Recovery for this desktop-originated connect attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_recovery: Option<bool>,
    /// Opaque recovery chain identifier shared by host and daemon retries for one Connect action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_chain: Option<String>,
}

/// `POST /v1/down` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownRequest {
    /// Whether to skip graceful teardown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
    /// Whether to reconcile product-owned helper state after stopping (Emergency recovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconcile: Option<bool>,
}

/// Persisted applied routing/configuration document and generation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingConfigResponse {
    /// Current applied configuration document, when one has been applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<serde_json::Value>,
    /// Applied configuration generation counter.
    pub generation: u64,
}

/// `POST /v1/apply` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRequest {
    /// Complete configuration document.
    pub config: serde_json::Value,
    /// Validate and diff without applying.
    #[serde(default)]
    pub dry_run: bool,
}

/// One validation diagnostic in the apply result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticView {
    /// Stable code.
    pub code: String,
    /// `error` or `warning`.
    pub severity: String,
    /// JSON Pointer to the offending value.
    pub pointer: String,
    /// One-line message.
    pub message: String,
    /// Optional explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result of validating and optionally applying a configuration document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResponse {
    /// Whether the document has no error diagnostics.
    pub valid: bool,
    /// Whether this was a dry run.
    pub dry_run: bool,
    /// Whether the configuration was applied.
    pub applied: bool,
    /// Generation after a successful apply.
    pub generation: u64,
    /// Diagnostics in deterministic order.
    pub diagnostics: Vec<DiagnosticView>,
    /// Human-readable diff lines against the previous applied document.
    pub diff: Vec<String>,
}

/// One profile in the configured profile directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileView {
    /// Profile name (file stem).
    pub name: String,
    /// File path.
    pub path: String,
    /// User-visible group name.
    #[serde(default = "default_profile_group")]
    pub group: String,
    /// Whether this is the active profile.
    pub active: bool,
    /// Whether validation succeeded.
    pub valid: bool,
    /// Selected outbound tag, when valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    /// Validation error, when invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn default_profile_group() -> String {
    "local".to_string()
}

/// One profile group with its member count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileGroupView {
    /// Group name.
    pub name: String,
    /// Number of profiles currently in the group.
    pub count: usize,
    /// Whether the active profile belongs to this group.
    pub active: bool,
    /// Whether this group is managed by a subscription feed.
    #[serde(default)]
    pub subscription_managed: bool,
}

/// Response listing profile groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileGroupsResponse {
    /// Groups in stable order.
    pub groups: Vec<ProfileGroupView>,
}

/// Body carrying one profile group name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileGroupRequest {
    /// Group name to create or assign.
    pub name: String,
}

/// One import loss report entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossView {
    /// `lossy`, `approximated`, `ignored` or `rejected`.
    pub severity: String,
    /// Source pointer such as `?flow`.
    pub pointer: String,
    /// Why the value was changed or dropped.
    pub reason: String,
}

/// `POST /v1/profiles/import` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRequest {
    /// Share link or JSONC configuration document.
    pub source: String,
    /// Optional profile name override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional local destination group. Defaults to the local group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Parsed share link returned without writing a profile.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileLinkPreview {
    /// Suggested profile name.
    pub name: String,
    /// Editable JSON configuration, which may contain credentials.
    pub source: String,
    /// Import limitations for the supplied link.
    pub losses: Vec<LossView>,
}

/// Result of importing a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportResponse {
    /// Whether the imported document validated and was written.
    pub valid: bool,
    /// Written profile name, when valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Written profile path, when valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Selected outbound tag, when valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// Validation diagnostics.
    #[serde(default)]
    pub diagnostics: Vec<DiagnosticView>,
    /// Import loss report.
    #[serde(default)]
    pub losses: Vec<LossView>,
}

/// `POST /v1/profiles/check` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRequest {
    /// JSONC configuration document to validate.
    pub source: String,
}

/// Result of validating a profile document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResponse {
    /// Whether the document has no error diagnostics.
    pub valid: bool,
    /// Diagnostics in deterministic order.
    #[serde(default)]
    pub diagnostics: Vec<DiagnosticView>,
}

/// Result of exporting a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportResponse {
    /// Profile name.
    pub name: String,
    /// `link` or `config`.
    pub format: String,
    /// Exported text.
    pub content: String,
}

/// Filters applied to profiles from one subscription feed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionFilters {
    /// Keep a profile when any pattern matches its id, protocol or server.
    #[serde(default)]
    pub include: Vec<String>,
    /// Drop a profile when any pattern matches its id, protocol or server.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Allowed protocol types; empty accepts every protocol.
    #[serde(default)]
    pub protocols: Vec<String>,
}

/// One subscription with metadata and a profile summary. The URL itself is never returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionView {
    /// Subscription name.
    pub name: String,
    /// Hash of the provider URL (never the URL, which may carry a token).
    pub url_hash: String,
    /// Auto-update interval in seconds.
    pub interval_secs: u64,
    /// Whether scheduled updates are enabled.
    pub enabled: bool,
    /// Whether private-network destinations are allowed for this subscription.
    pub allow_private: bool,
    /// Feed filters.
    pub filters: SubscriptionFilters,
    /// `never_updated`, `updated`, `unchanged`, `error` or `cancelled`.
    pub status: String,
    /// Unix seconds of the last update attempt.
    pub last_checked_at: Option<i64>,
    /// Revision bumped when an update changes profiles.
    pub last_revision: u64,
    /// Number of profiles in the group.
    pub profile_count: usize,
    /// Profile identifiers in provider order.
    pub profile_ids: Vec<String>,
    /// Redacted error from the last update, when any.
    pub last_error: Option<String>,
}

/// Local-only, on-demand reveal of one subscription provider URL.
///
/// This response is never embedded in list responses, backups, logs or OpenAPI examples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUrlRevealResponse {
    /// Subscription name.
    pub name: String,
    /// Provider URL revealed only to the local owner for the active view.
    pub url: String,
}

/// List of subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionListResponse {
    /// Subscriptions in name order.
    pub subscriptions: Vec<SubscriptionView>,
}

/// `POST /v1/subscriptions` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSubscriptionRequest {
    /// Subscription name.
    pub name: String,
    /// Provider URL; stored privately and never returned or logged.
    pub url: String,
    /// Optional interval in seconds (default 3600, range 60..=604800).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    /// Whether scheduled updates are enabled (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Whether private-network destinations are allowed (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private: Option<bool>,
    /// Optional filters.
    #[serde(default)]
    pub filters: SubscriptionFilters,
}

/// `PUT /v1/subscriptions/{name}` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSubscriptionRequest {
    /// Optional interval in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    /// Optional enabled flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Optional private-network allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private: Option<bool>,
    /// Optional replacement filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters: Option<SubscriptionFilters>,
    /// Optional replacement URL (resets the feed state).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Result of updating one subscription now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUpdateResponse {
    /// Subscription after the attempt.
    pub subscription: SubscriptionView,
    /// Whether profiles changed.
    pub changed: bool,
    /// Added profile identifiers.
    pub added: Vec<String>,
    /// Updated profile identifiers.
    pub updated: Vec<String>,
    /// Removed profile identifiers.
    pub removed: Vec<String>,
    /// Unchanged profile identifiers.
    pub unchanged: Vec<String>,
}

/// Result of requesting cancellation of one subscription update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionCancelResponse {
    /// Whether an in-flight update was signalled.
    pub cancelled: bool,
}

/// Query for route introspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteResolveQuery {
    /// Domain or IP address.
    pub target: String,
    /// `tcp` or `udp`.
    pub network: String,
    /// Destination port.
    pub port: u16,
}

/// Matched rule and outbound for one flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteResolveResponse {
    /// Queried target.
    pub target: String,
    /// Queried network.
    pub network: String,
    /// Queried port.
    pub port: u16,
    /// Selected outbound tag.
    pub outbound: String,
    /// Matched rule index, when a rule answered.
    pub rule: Option<usize>,
    /// `domain`, `ip` or `final`.
    pub stage: String,
    /// Router generation that answered.
    pub generation: u64,
}

/// Read-only balancer policy and health from one active profile generation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancerStatusResponse {
    /// Active router generation, absent while disconnected.
    pub generation: Option<u64>,
    /// Configured groups in the active router.
    pub groups: Vec<BalancerGroupView>,
    /// Health indexed by outbound tag, including configured fallbacks.
    pub outbounds: Vec<BalancerOutboundView>,
}

/// One balancer group's configuration, without running a selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancerGroupView {
    /// Group tag.
    pub tag: String,
    /// Selection strategy name.
    pub strategy: BalancerStrategyView,
    /// Resolved member tags in selection order.
    pub members: Vec<String>,
    /// Explicit backup outbound, if configured.
    pub fallback: Option<String>,
    /// Last routing decision for a connection, when the group has handled traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_selection: Option<BalancerSelectionView>,
}

/// The last routing decision made by an outbound group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BalancerSelectionView {
    /// A configured member was selected.
    Member {
        /// Selected outbound tag.
        outbound: String,
    },
    /// The configured backup was selected.
    Fallback {
        /// Selected backup tag.
        outbound: String,
    },
    /// No eligible outbound is available.
    Unavailable,
}

/// Available outbound group strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BalancerStrategyView {
    /// Uniform choice among eligible members.
    Random,
    /// Rotate among eligible members.
    RoundRobin,
    /// Prefer the lowest recent RTT.
    LeastPing,
    /// Prefer stability based on the configured sample thresholds.
    LeastLoad,
    /// Use the first eligible member.
    Failover,
}

/// What the current session knows about an outbound's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BalancerHealth {
    /// No probe is configured for this outbound.
    Unmonitored,
    /// A probe is configured and has yet to report a result.
    Pending,
    /// The last result is too old for routing decisions.
    Stale,
    /// Current observations indicate the outbound is reachable.
    Healthy,
    /// Current observations indicate the outbound is unreachable.
    Unreachable,
}

/// Sanitized probe state without endpoint details or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancerOutboundView {
    /// Outbound tag used by group members and fallbacks.
    pub tag: String,
    /// Current health state.
    pub health: BalancerHealth,
    /// Age of the last result in milliseconds, including stale results.
    pub age_ms: Option<u64>,
    /// Latest fresh round-trip time in milliseconds.
    pub latency_ms: Option<u64>,
    /// Number of attempts in the current window.
    pub samples: Option<usize>,
    /// Number of failed attempts in the current window.
    pub failures: Option<usize>,
}

/// One configured DNS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServerView {
    /// Resolver tag.
    pub tag: String,
    /// Resolver address.
    pub address: String,
    /// Resolver path: `local` (physical/direct) or `tunnel`.
    #[serde(default)]
    pub path: String,
}

/// One configured DNS split rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuleView {
    /// Resolver tag selected by the rule.
    pub server: String,
    /// Domain suffixes matched by the rule.
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    /// Domain keywords matched by the rule.
    #[serde(default)]
    pub domain_keyword: Vec<String>,
}

/// One selectable remote or local DNS resolver option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolverOptionView {
    /// Preset identifier stored in preferences.
    pub id: String,
    /// Human-readable label.
    pub label: String,
    /// `remote` or `local` selection scope.
    pub scope: String,
    /// Resolver address, or empty for the automatic remote choice.
    pub address: String,
    /// Protocol marker: `auto`, `system`, `doh`, `dot` or `udp`.
    pub protocol: String,
    /// Whether the option can work with the active profile outbound.
    pub available: bool,
    /// Plain-language reason when the option is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `POST /v1/dns/preferences` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsPreferencesRequest {
    /// Remote DNS preset id, UDP address, DoT endpoint or DoH endpoint; omitted keeps the current value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// Local DNS preset id or UDP address; omitted keeps the current value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
}

/// Current DNS state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStatusResponse {
    /// Resolver mode such as `captured-local` or `disabled`.
    pub mode: String,
    /// Configured servers.
    pub servers: Vec<DnsServerView>,
    /// Final resolver tag.
    pub final_server: Option<String>,
    /// Entries in the active cache.
    pub cache_entries: usize,
    /// Runtime generation.
    pub generation: u64,
    /// Whether the active outbound can carry plain UDP DNS (VLESS UDP associations).
    #[serde(default = "default_true_flag")]
    pub udp_dns_available: bool,
    /// Whether encrypted public DoH/DoT resolvers are configured as a fallback.
    #[serde(default)]
    pub encrypted_dns_fallback: bool,
    /// Active remote DNS preset id or custom endpoint.
    #[serde(default)]
    pub remote_preference: String,
    /// Active local DNS preset id or custom endpoint.
    #[serde(default)]
    pub local_preference: String,
    /// Selectable remote and local resolver presets.
    #[serde(default)]
    pub resolver_options: Vec<DnsResolverOptionView>,
    /// Effective local resolver tag for direct-routed names, when present.
    #[serde(default)]
    pub local_server: Option<String>,
    /// Effective remote resolver tag for proxied names.
    #[serde(default)]
    pub remote_server: Option<String>,
    /// Configured DNS split rules.
    #[serde(default)]
    pub rules: Vec<DnsRuleView>,
}

fn default_true_flag() -> bool {
    true
}

/// Result of flushing the DNS cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFlushResponse {
    /// Entries dropped.
    pub entries_dropped: usize,
}

/// Result of clearing a retained log or event buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogClearResponse {
    /// Entries removed.
    pub entries_cleared: usize,
}

/// `POST /v1/probe` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRequest {
    /// Per-probe timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

/// One probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResultView {
    /// Probe name.
    pub name: String,
    /// Whether it passed.
    pub ok: bool,
    /// Observation or error detail.
    pub detail: String,
}

/// Probe response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResponse {
    /// Timeout requested.
    pub timeout_secs: u64,
    /// Probe results.
    pub probes: Vec<ProbeResultView>,
}

/// One daemon log entry, also one NDJSON line on `/v1/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Unix seconds.
    pub at: i64,
    /// `info`, `warn` or `error`.
    pub level: String,
    /// Human-readable message, never carrying credentials.
    pub message: String,
}

/// One routing or connection log entry, also one NDJSON line on `/v1/routing/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingLogEntry {
    /// Unix seconds.
    pub at: i64,
    /// `debug`, `info`, `warn` or `error`.
    pub level: String,
    /// Routing category such as `router`, `inbound`, `outbound`, `dns` or `connection`.
    pub category: String,
    /// Human-readable routing line, never carrying credentials or packet payloads.
    pub message: String,
}

/// One daemon state-change event, also one NDJSON line on `/v1/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEntry {
    /// Unix seconds.
    pub at: i64,
    /// Event kind such as `up`, `down` or `apply`.
    pub kind: String,
    /// Event detail.
    pub detail: String,
}

/// Appearance and theme settings stored by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppearanceSettings {
    /// Theme pack: `system`, `daylight`, `midnight`, `frost` or `high-contrast`.
    pub theme_pack: String,
    /// `light`, `dark` or `system`.
    pub appearance: String,
    /// Accent token key: `gold`, `blue` or `teal`.
    pub accent: String,
    /// `comfortable` or `compact`.
    pub density: String,
    /// `full` or `reduced`.
    pub motion: String,
    /// Whether the Frost translucent skin is enabled.
    pub transparency: bool,
    /// Base font size in CSS pixels (10..=24).
    pub font_size: u8,
    /// Font family key: `system`, `sans`, `serif` or `mono`.
    pub font_family: String,
    /// Profiles table column IDs in display order. Empty uses the default layout.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profile_columns: Vec<String>,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_pack: "daylight".to_string(),
            appearance: "system".to_string(),
            accent: "gold".to_string(),
            density: "comfortable".to_string(),
            motion: "full".to_string(),
            transparency: false,
            font_size: 14,
            font_family: "system".to_string(),
            profile_columns: Vec::new(),
        }
    }
}

/// Locale and text direction settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocaleSettings {
    /// Interface language: `en`.
    pub language: String,
    /// Layout direction: `auto`, `ltr` or `rtl`.
    pub direction: String,
}

impl Default for LocaleSettings {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
            direction: "auto".to_string(),
        }
    }
}

/// When the macOS desktop should appear in the Dock.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockVisibility {
    /// Keep the normal application icon.
    #[default]
    Always,
    /// Show the icon only while the main window is visible.
    WhenVisible,
    /// Use the menu bar even when the window is open.
    Never,
}

impl DockVisibility {
    fn is_default(&self) -> bool {
        *self == Self::Always
    }
}

/// Window, tray and startup settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WindowSettings {
    /// Dock icon preference. Omit the default for older settings readers.
    #[serde(skip_serializing_if = "DockVisibility::is_default")]
    pub dock_visibility: DockVisibility,
    /// Hide to tray instead of quitting when the window closes.
    pub close_to_tray: bool,
    /// Start hidden in the tray/menu bar.
    pub start_minimized: bool,
    /// Keep the ordonnanzd core running in the background after the desktop app quits.
    pub keep_core_running_in_background: bool,
    /// Reconnect the last active profile when the desktop app reopens after the core was
    /// not kept in the background.
    pub auto_reconnect: bool,
    /// Tray/menu actions allowed in the tray menu.
    pub tray_actions: Vec<String>,
}

impl Default for WindowSettings {
    fn default() -> Self {
        Self {
            dock_visibility: DockVisibility::Always,
            close_to_tray: false,
            start_minimized: false,
            keep_core_running_in_background: false,
            auto_reconnect: true,
            tray_actions: vec![
                "toggle_connection".to_string(),
                "show".to_string(),
                "quit".to_string(),
            ],
        }
    }
}

/// Supported connection mode strings.
pub const CONNECTION_MODES: &[&str] = &[
    "tun",
    "tun+system-proxy",
    "tun+local-proxy",
    "system-proxy",
    "local-proxy",
    "optimizer",
    "native",
];

/// Connection defaults used by the desktop client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionSettings {
    /// `tun`, `tun+system-proxy`, `tun+local-proxy`, `system-proxy`, `local-proxy`, `optimizer` or `native`.
    pub mode: String,
    /// Local mixed/system proxy port.
    pub proxy_port: u16,
    /// Whether local proxy listeners accept LAN clients.
    pub allow_lan: bool,
    /// Send private destination addresses and local domain names directly. Defaults to on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_direct: Option<bool>,
    /// Tunnel MTU.
    pub mtu: u16,
    /// IPv6 policy: `tunnel`, `direct` or `block`.
    pub ipv6_policy: String,
    /// Whether TLS certificate validation may be relaxed where a profile allows it.
    pub allow_insecure_tls: bool,
    /// Maximum simultaneous local mixed-proxy connections (1..=4096).
    pub max_connections: u16,
    /// TUN TCP socket capacity per direction in KiB (16, 32 or 64).
    pub tun_tcp_buffer_kib: u16,
    /// TUN TCP queue depth per direction in chunks (4, 8, 16 or 32).
    pub tun_tcp_queue_chunks: u16,
    /// Periodic TUN poll interval in milliseconds (5, 10 or 20).
    pub tun_poll_interval_ms: u16,
    /// Adjust TUN streaming windows to changes in arrival timing.
    pub tun_adaptive_jitter: bool,
    /// Shared TCP download burst payload budget in MiB (0, 1, 4, 8 or 16).
    pub tun_stream_buffer_mib: u16,
    /// Scheduling order, weighting and ordinary traffic service for TUN.
    pub tun_priority: ordonnanz_core::priority::TunPriority,
    /// macOS helper TUN DNS timeout per upstream in seconds (3, 5, 10 or 15).
    pub macos_tun_dns_timeout_secs: u16,
    /// Linux-only alternative: temporarily suspend NetworkManager's physical-interface
    /// connectivity check while a TUN session is active so GNOME/KDE does not show a
    /// question-mark indicator. Off by default; normal Linux connections work without it.
    pub linux_networkmanager_connectivity_workaround: bool,
    /// Optional Windows OS prefix bypass list (IPv4/IPv6 CIDRs routed outside the tunnel).
    /// Off by default; bypassed traffic is not captured or shown in the flow ledger.
    pub windows_bypass_prefixes: Vec<String>,
    /// Whether strict-route protection blocks non-permitted outbound DNS/DNS-over-TLS
    /// ports (53/853) outside loopback and ordonnanz paths. Defaults to on.
    pub strict_route: bool,
    /// Retry after an unexpected interruption of a desktop helper-based tunnel.
    pub reconnect_on_network_change: bool,
    /// Automatically diagnose and repair known local connection problems and retry the connection.
    pub auto_recovery: bool,
    /// macOS, Windows and Linux helper-based TUN. Block direct internet even when the VPN is disconnected.
    pub kill_switch: bool,
}

impl Default for ConnectionSettings {
    fn default() -> Self {
        Self {
            mode: "tun".to_string(),
            proxy_port: 2090,
            allow_lan: false,
            private_direct: None,
            mtu: 1420,
            ipv6_policy: "block".to_string(),
            allow_insecure_tls: false,
            max_connections: 384,
            tun_tcp_buffer_kib: 64,
            tun_tcp_queue_chunks: 32,
            tun_poll_interval_ms: 10,
            tun_adaptive_jitter: true,
            tun_stream_buffer_mib: 4,
            tun_priority: Default::default(),
            macos_tun_dns_timeout_secs: 5,
            linux_networkmanager_connectivity_workaround: false,
            windows_bypass_prefixes: Vec::new(),
            strict_route: true,
            reconnect_on_network_change: true,
            auto_recovery: true,
            kill_switch: false,
        }
    }
}

/// Network test defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TestingSettings {
    /// URL used for latency and connectivity checks.
    pub url: String,
    /// Per-test timeout in seconds.
    pub timeout_secs: u64,
    /// Maximum concurrent tests.
    pub concurrency: u8,
    /// Ordered service checks to run.
    pub service_checks: Vec<String>,
}

impl Default for TestingSettings {
    fn default() -> Self {
        Self {
            url: "https://www.gstatic.com/generate_204".to_string(),
            timeout_secs: 10,
            concurrency: 4,
            service_checks: vec!["dns".to_string(), "stun".to_string(), "canary".to_string()],
        }
    }
}

/// Defaults for new subscriptions. `hwid` and `custom_params` are secrets excluded from backups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubscriptionSettings {
    /// Default update interval in seconds.
    pub interval_secs: u64,
    /// Optional HWID value sent to providers that support it.
    pub hwid: String,
    /// Optional provider custom query parameters.
    pub custom_params: BTreeMap<String, String>,
}

impl Default for SubscriptionSettings {
    fn default() -> Self {
        Self {
            interval_secs: 3600,
            hwid: String::new(),
            custom_params: BTreeMap::new(),
        }
    }
}

/// Log display settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingSettings {
    /// Minimum log level: `trace`, `debug`, `info`, `warn` or `error`.
    pub level: String,
    /// Lines matching this pattern are hidden in the log view.
    pub hide_lines: String,
    /// Maximum retained log lines.
    pub max_lines: usize,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            hide_lines: String::new(),
            max_lines: 5000,
        }
    }
}

/// Local integration settings. Remote control API binding is not supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntegrationsSettings {
    /// Local control API port metadata.
    pub api_port: u16,
    /// Local control API path prefix.
    pub api_path: String,
    /// Remote bind flag; must remain false until TLS and auth are implemented.
    pub remote_bind: bool,
}

impl Default for IntegrationsSettings {
    fn default() -> Self {
        Self {
            api_port: 8787,
            api_path: "/api".to_string(),
            remote_bind: false,
        }
    }
}

/// Auto-update preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesSettings {
    /// Check for updates automatically.
    pub auto_check: bool,
    /// Update channel: `stable` or `beta`.
    pub channel: String,
}

impl Default for UpdatesSettings {
    fn default() -> Self {
        Self {
            auto_check: true,
            channel: "stable".to_string(),
        }
    }
}

/// macOS desktop widget and Control Center control preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NativeSurfacesSettings {
    /// Profile the widget/control connects; empty follows the active or last used profile.
    pub target_profile: String,
    /// Whether widget/control Connect and Disconnect actions are allowed.
    pub allow_actions: bool,
    /// Whether the widget shows the active or target profile name.
    pub show_profile_name: bool,
    /// Widget timeline refresh interval in minutes (5..=60).
    pub refresh_minutes: u16,
    /// Widget background icon: app, shield, lock, globe, network, bolt, moon or custom.
    pub widget_icon: String,
}

impl Default for NativeSurfacesSettings {
    fn default() -> Self {
        Self {
            target_profile: String::new(),
            allow_actions: true,
            show_profile_name: true,
            refresh_minutes: 15,
            widget_icon: "app".to_string(),
        }
    }
}

/// Canonical modifier order accepted in shortcut chords.
pub const SHORTCUT_MODIFIERS: &[&str] = &["ctrl", "alt", "shift", "meta"];

/// Named key tokens accepted at the end of a shortcut chord.
pub const SHORTCUT_NAMED_KEYS: &[&str] = &[
    "enter",
    "escape",
    "tab",
    "space",
    "backspace",
    "delete",
    "insert",
    "home",
    "end",
    "pageup",
    "pagedown",
    "up",
    "down",
    "left",
    "right",
    "f1",
    "f2",
    "f3",
    "f4",
    "f5",
    "f6",
    "f7",
    "f8",
    "f9",
    "f10",
    "f11",
    "f12",
];

/// Operating-system shortcut convention families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutPlatform {
    /// macOS uses Command (meta) for app actions and Option/Shift combinations.
    Macos,
    /// Windows and Linux use Ctrl/Shift combinations.
    WindowsLinux,
}

impl ShortcutPlatform {
    /// Shortcut convention family of the current build host.
    pub fn host() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::WindowsLinux
        }
    }
}

const DESKTOP_DEFAULTS_MACOS: &[(&str, &str)] = &[
    ("desktop.help", "f1"),
    ("desktop.element-hints", "f2"),
    ("desktop.nav.connection", "meta+1"),
    ("desktop.nav.profiles", "meta+2"),
    ("desktop.nav.gaming", "shift+meta+g"),
    ("desktop.nav.connections", "meta+3"),
    ("desktop.nav.routing", "meta+4"),
    ("desktop.nav.routing-system", "meta+5"),
    ("desktop.nav.route-tester", "meta+6"),
    ("desktop.nav.core", "meta+7"),
    ("desktop.nav.logs", "meta+8"),
    ("desktop.nav.monitoring", "shift+meta+m"),
    ("desktop.nav.settings", "meta+,"),
    ("desktop.nav.onboarding", "shift+meta+p"),
    ("desktop.nav.diagnostics", "shift+meta+d"),
    ("desktop.connection.toggle", "shift+meta+c"),
];

const DESKTOP_DEFAULTS_WINDOWS_LINUX: &[(&str, &str)] = &[
    ("desktop.help", "f1"),
    ("desktop.element-hints", "f2"),
    ("desktop.nav.connection", "ctrl+1"),
    ("desktop.nav.profiles", "ctrl+2"),
    ("desktop.nav.gaming", "ctrl+shift+g"),
    ("desktop.nav.connections", "ctrl+3"),
    ("desktop.nav.routing", "ctrl+4"),
    ("desktop.nav.routing-system", "ctrl+5"),
    ("desktop.nav.route-tester", "ctrl+6"),
    ("desktop.nav.core", "ctrl+7"),
    ("desktop.nav.logs", "ctrl+8"),
    ("desktop.nav.monitoring", "ctrl+shift+m"),
    ("desktop.nav.settings", "ctrl+,"),
    ("desktop.nav.onboarding", "ctrl+shift+p"),
    ("desktop.nav.diagnostics", "ctrl+shift+d"),
    ("desktop.connection.toggle", "ctrl+shift+c"),
];

const TERMINAL_DEFAULT_BINDINGS: &[(&str, &str)] = &[
    ("tui.help", "?"),
    ("tui.details", "d"),
    ("tui.quit", "q"),
    ("tui.refresh", "r"),
    ("tui.next-tab", "tab"),
    ("tui.prev-tab", "shift+tab"),
    ("tui.tab-1", "1"),
    ("tui.tab-2", "2"),
    ("tui.tab-3", "3"),
    ("tui.tab-4", "4"),
    ("tui.up", "up"),
    ("tui.down", "down"),
    ("tui.activate", "enter"),
    ("tui.toggle-connection", "space"),
    ("tui.vim.up", "k"),
    ("tui.vim.down", "j"),
    ("tui.vim.prev-tab", "h"),
    ("tui.vim.next-tab", "l"),
    ("tui.vim.top", "g"),
    ("tui.vim.bottom", "shift+g"),
];

/// Default shortcut bindings for one operating-system family.
pub fn default_shortcut_bindings_for(platform: ShortcutPlatform) -> BTreeMap<String, String> {
    let desktop = match platform {
        ShortcutPlatform::Macos => DESKTOP_DEFAULTS_MACOS,
        ShortcutPlatform::WindowsLinux => DESKTOP_DEFAULTS_WINDOWS_LINUX,
    };
    desktop
        .iter()
        .chain(TERMINAL_DEFAULT_BINDINGS.iter())
        .map(|(action, chord)| ((*action).to_string(), (*chord).to_string()))
        .collect()
}

/// Default shortcut bindings for the current host platform.
pub fn default_shortcut_bindings() -> BTreeMap<String, String> {
    default_shortcut_bindings_for(ShortcutPlatform::host())
}

/// Whether a single key token is valid at the end of a shortcut chord.
pub fn is_valid_shortcut_key(key: &str) -> bool {
    if SHORTCUT_NAMED_KEYS.contains(&key) {
        return true;
    }
    let mut characters = key.chars();
    match (characters.next(), characters.next()) {
        (Some(character), None) if character.is_ascii_lowercase() || character.is_ascii_digit() => {
            true
        }
        (Some('?' | '/' | ',' | '.' | ';' | '\'' | '[' | ']' | '-' | '=' | '\\' | '`'), None) => {
            true
        }
        _ => false,
    }
}

/// Whether a shortcut chord is empty (unbound) or structured as canonical
/// `modifier+...+key` tokens (for example `ctrl+shift+c` or `?`).
pub fn is_valid_shortcut_chord(chord: &str) -> bool {
    if chord.is_empty() {
        return true;
    }
    if chord.len() > 64 {
        return false;
    }
    let parts: Vec<&str> = chord.split('+').collect();
    let Some((key, modifiers)) = parts.split_last() else {
        return false;
    };
    if key.is_empty() || modifiers.iter().any(|modifier| modifier.is_empty()) {
        return false;
    }
    if !is_valid_shortcut_key(key) {
        return false;
    }
    let mut previous: Option<usize> = None;
    for modifier in modifiers {
        let Some(index) = SHORTCUT_MODIFIERS
            .iter()
            .position(|candidate| candidate == modifier)
        else {
            return false;
        };
        if previous.is_some_and(|last| index <= last) {
            return false;
        }
        previous = Some(index);
    }
    true
}

/// In-app and terminal keyboard shortcut preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShortcutsSettings {
    /// Whether configurable keyboard shortcuts are active in the desktop app and terminal dashboard.
    pub enabled: bool,
    /// Whether shortcut hints are shown next to controls and in the terminal footer.
    pub show_hints: bool,
    /// Whether the terminal dashboard accepts Vim-style keys (`j`/`k` down/up, `h`/`l`
    /// previous/next tab, `g`/`G` first/last tab).
    pub vim_keys: bool,
    /// Optional action id to canonical chord overrides (for example `ctrl+shift+c`). Omitted
    /// actions use the current operating system's defaults; an empty string unbinds an action.
    pub bindings: BTreeMap<String, String>,
}

impl Default for ShortcutsSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            show_hints: true,
            vim_keys: true,
            bindings: BTreeMap::new(),
        }
    }
}

impl ShortcutsSettings {
    /// Reorder a complete legacy numbered sidebar preset while retaining its modifier.
    ///
    /// Partial presets, individually changed bindings, and unrelated shortcuts are preserved.
    pub fn migrate_legacy_sidebar(&mut self) {
        const OLD_ORDERS: &[&[&str]] = &[
            &[
                "connection",
                "profiles",
                "logs",
                "connections",
                "testing",
                "routing",
                "routing-system",
                "route-tester",
                "dns",
                "core",
            ],
            &[
                "connection",
                "profiles",
                "connections",
                "testing",
                "routing",
                "routing-system",
                "route-tester",
                "dns",
                "core",
                "logs",
            ],
            &[
                "connection",
                "profiles",
                "connections",
                "routing",
                "routing-system",
                "route-tester",
                "dns",
                "core",
                "logs",
            ],
        ];
        let Some(modifier) = self
            .bindings
            .get("desktop.nav.connection")
            .and_then(|chord| chord.strip_suffix("+1"))
            .filter(|modifier| matches!(*modifier, "alt" | "meta" | "ctrl"))
        else {
            return;
        };
        let Some(order) = OLD_ORDERS.iter().find(|order| {
            order.iter().enumerate().all(|(index, id)| {
                self.bindings.get(&format!("desktop.nav.{id}"))
                    == Some(&format!("{modifier}+{}", (index + 1) % 10))
            })
        }) else {
            return;
        };
        let mut next = self.bindings.clone();
        for id in *order {
            next.remove(&format!("desktop.nav.{id}"));
        }
        for &(id, binding) in DESKTOP_DEFAULTS_MACOS {
            let Some(number) = binding
                .strip_prefix("meta+")
                .filter(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit())
            else {
                continue;
            };
            if !id.starts_with("desktop.nav.") {
                continue;
            }
            let chord = format!("{modifier}+{number}");
            if next
                .iter()
                .any(|(action, binding)| action.starts_with("desktop.") && binding == &chord)
            {
                return;
            }
            next.insert(id.to_string(), chord);
        }
        self.bindings = next;
    }
}

/// Per-user connection security defaults and guide visibility.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySettings {
    /// Default connection policy. Require in the profile or settings takes precedence.
    pub post_quantum_policy: PostQuantumPolicy,
    /// Stable tip IDs suppressed by this user. Future IDs survive a settings backup.
    pub dismissed_tips: std::collections::BTreeSet<String>,
}

/// Update the visibility of one security tip atomically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityTipUpdate {
    /// Stable ID of the tip shown in one section.
    pub id: String,
    /// Hide the tip when true, or show it again when false.
    pub dismissed: bool,
}

/// Typed persisted desktop/daemon settings document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SettingsDocument {
    /// Settings schema version; only version 1 is accepted.
    pub schema_version: u32,
    /// Appearance and theme options.
    pub appearance: AppearanceSettings,
    /// Locale and direction.
    pub locale: LocaleSettings,
    /// Window and tray options.
    pub window: WindowSettings,
    /// Connection defaults.
    pub connection: ConnectionSettings,
    /// Network test defaults.
    pub testing: TestingSettings,
    /// Subscription defaults.
    pub subscriptions: SubscriptionSettings,
    /// Log view options.
    pub logging: LoggingSettings,
    /// Integration options.
    pub integrations: IntegrationsSettings,
    /// Update preferences.
    pub updates: UpdatesSettings,
    /// macOS widget and Control Center control preferences.
    pub native_surfaces: NativeSurfacesSettings,
    /// Desktop and terminal keyboard shortcut preferences.
    pub shortcuts: ShortcutsSettings,
    /// Security preferences. Older settings and backups may omit this section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecuritySettings>,
}

impl Default for SettingsDocument {
    fn default() -> Self {
        Self {
            schema_version: 1,
            appearance: AppearanceSettings::default(),
            locale: LocaleSettings::default(),
            window: WindowSettings::default(),
            connection: ConnectionSettings::default(),
            testing: TestingSettings::default(),
            subscriptions: SubscriptionSettings::default(),
            logging: LoggingSettings::default(),
            integrations: IntegrationsSettings::default(),
            updates: UpdatesSettings::default(),
            native_surfaces: NativeSurfacesSettings::default(),
            shortcuts: ShortcutsSettings::default(),
            security: Some(SecuritySettings::default()),
        }
    }
}

impl SettingsDocument {
    /// The default key-exchange policy, including legacy settings without a security section.
    pub fn requires_hybrid_key_exchange(&self) -> bool {
        self.security
            .as_ref()
            .is_some_and(|settings| settings.post_quantum_policy == PostQuantumPolicy::Require)
    }
}

/// One honest capability flag for settings options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityView {
    /// Stable capability key such as `connection.system_proxy`.
    pub key: String,
    /// Whether the backend currently implements the feature.
    pub supported: bool,
    /// Human-readable status or limitation.
    pub detail: String,
}

/// Settings plus backend capability flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsResponse {
    /// Current settings.
    pub settings: SettingsDocument,
    /// Capability flags for this build/platform.
    pub capabilities: Vec<CapabilityView>,
}

/// Capabilities-only response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsCapabilitiesResponse {
    /// Capability flags for this build/platform.
    pub capabilities: Vec<CapabilityView>,
}

/// Portable settings backup; secret fields are included only when explicitly requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SettingsBackup {
    /// Backup schema version; only version 1 is accepted.
    pub schema_version: u32,
    /// Unix seconds when the backup was exported.
    pub exported_at: Option<i64>,
    /// Settings document (secret fields included only when `include_secrets` is true).
    pub settings: SettingsDocument,
    /// Sections explicitly included in this backup; empty means all sections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<String>,
    /// Whether subscription secret fields were explicitly included in this backup.
    #[serde(default)]
    pub include_secrets: bool,
}

impl Default for SettingsBackup {
    fn default() -> Self {
        Self {
            schema_version: 1,
            exported_at: None,
            settings: SettingsDocument::default(),
            sections: Vec::new(),
            include_secrets: false,
        }
    }
}

/// Encrypted portable settings backup (schema version 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedSettingsBackup {
    /// Encrypted backup schema version; only version 2 is accepted.
    pub schema_version: u32,
    /// Unix seconds when the backup was exported.
    #[serde(default)]
    pub exported_at: Option<i64>,
    /// Format marker: `ordonnanz-settings-backup`.
    pub format: String,
    /// AEAD cipher: `chacha20-poly1305`.
    pub algorithm: String,
    /// Password KDF: `pbkdf2-hmac-sha256`.
    pub kdf: String,
    /// PBKDF2 iteration count.
    pub kdf_iterations: u32,
    /// Base64-encoded random salt.
    pub salt: String,
    /// Base64-encoded random nonce.
    pub nonce: String,
    /// Base64-encoded ciphertext with authentication tag.
    pub ciphertext: String,
}

/// One storage location or category reported by System Monitoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLocationView {
    /// Stable category key such as `profiles`, `rule-sets` or `daemon-state`.
    pub category: String,
    /// Human-readable label.
    pub label: String,
    /// Absolute filesystem path.
    pub path: String,
    /// Recursive size in bytes.
    pub bytes: u64,
    /// Number of files counted.
    pub files: u64,
    /// Whether the path currently exists.
    pub exists: bool,
    /// Optional clarification such as truncation or missing directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One configuration file with exact size and location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageFileView {
    /// File category: `profile`, `subscription-profile`, `daemon-state` or `subscription-seed`.
    pub category: String,
    /// Display name.
    pub name: String,
    /// Absolute filesystem path.
    pub path: String,
    /// Exact size in bytes.
    pub bytes: u64,
    /// Unix seconds of the last modification, when available.
    pub modified_at: Option<i64>,
}

/// Storage and configuration footprint report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMonitoringView {
    /// Profiles directory path.
    pub profiles_dir: String,
    /// Daemon state directory path.
    pub state_dir: String,
    /// Total managed bytes across all reported locations.
    pub total_bytes: u64,
    /// Bytes occupied by profile and subscription configuration files.
    pub config_bytes: u64,
    /// Number of configuration files (.ordn) found.
    pub config_files: usize,
    /// Storage locations and category totals.
    pub locations: Vec<StorageLocationView>,
    /// Individual configuration files with exact sizes and paths.
    pub files: Vec<StorageFileView>,
}

/// One running application/core process with measured resource usage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentProcessView {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier.
    pub ppid: u32,
    /// Process name or executable basename.
    pub name: String,
    /// Component role: `daemon`, `desktop`, `helper` or `component`.
    pub role: String,
    /// Resolved executable path shown by the OS.
    pub executable: String,
    /// Size of the executable file in bytes when readable.
    pub executable_bytes: Option<u64>,
    /// Process state code from the OS.
    pub state: String,
    /// Current CPU utilization percentage.
    pub cpu_percent: f64,
    /// Resident memory in bytes.
    pub memory_bytes: u64,
    /// Virtual memory in bytes when the platform reports a meaningful value.
    ///
    /// Omitted on macOS because the OS virtual size includes hundreds of GiB of reserved
    /// address-space guard mappings and is not a meaningful per-process usage measurement.
    pub virtual_memory_bytes: Option<u64>,
    /// Cumulative bytes read from disk when the OS reports it.
    pub disk_read_bytes: Option<u64>,
    /// Cumulative bytes written to disk when the OS reports it.
    pub disk_write_bytes: Option<u64>,
    /// GPU utilization percentage when measurable.
    pub gpu_percent: Option<f64>,
    /// Elapsed process lifetime in seconds when reported.
    pub uptime_secs: Option<u64>,
    /// Honest notes about unavailable per-process metrics.
    pub notes: Vec<String>,
}

/// One GPU device and its measured utilization when available.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuMonitoringView {
    /// Device name.
    pub name: String,
    /// GPU utilization percentage.
    pub utilization_percent: Option<f64>,
    /// Memory used in bytes.
    pub memory_used_bytes: Option<u64>,
    /// Total memory in bytes.
    pub memory_total_bytes: Option<u64>,
    /// Source tool that produced the measurement.
    pub source: String,
}

/// Complete System Monitoring snapshot: storage, configs, processes and GPUs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemMonitoringResponse {
    /// Platform identifier: `macos`, `linux` or `windows`.
    pub platform: String,
    /// Hostname.
    pub hostname: String,
    /// Unix seconds when the snapshot was collected.
    pub generated_at: i64,
    /// Storage and configuration footprint.
    pub storage: StorageMonitoringView,
    /// Running application/core component processes.
    pub processes: Vec<ComponentProcessView>,
    /// GPU devices measured by available tools.
    pub gpus: Vec<GpuMonitoringView>,
    /// Aggregate current CPU percentage across matched processes.
    pub total_cpu_percent: f64,
    /// Aggregate resident memory in bytes across matched processes.
    pub total_memory_bytes: u64,
    /// Collector notes for partial or unavailable measurements.
    pub notes: Vec<String>,
}

/// Either a plain schema-1 backup or an encrypted schema-2 backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SettingsBackupDocument {
    /// Plain backup.
    Plain(Box<SettingsBackup>),
    /// Passphrase-encrypted backup.
    Encrypted(EncryptedSettingsBackup),
}

/// Request to export a plain or encrypted backup with selected sections.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SettingsBackupRequest {
    /// Section keys to include; empty means all sections.
    #[serde(default)]
    pub sections: Vec<String>,
    /// Optional passphrase; when non-empty the backup is encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// Include secret subscription fields (HWID and custom parameters) in the backup.
    #[serde(default)]
    pub include_secrets: bool,
}

impl std::fmt::Debug for SettingsBackupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SettingsBackupRequest")
            .field("sections", &self.sections)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("include_secrets", &self.include_secrets)
            .finish()
    }
}

/// Request to restore a plain or encrypted backup, optionally with its passphrase.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsRestoreRequest {
    /// Backup document to restore.
    pub backup: SettingsBackupDocument,
    /// Passphrase for an encrypted backup; ignored for plain backups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for SettingsRestoreRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SettingsRestoreRequest")
            .field("backup", &self.backup)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// One live or recently closed connection/flow visible to the control API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionView {
    /// Stable public flow identifier assigned by the daemon ledger.
    pub id: u64,
    /// `tcp` or `udp`.
    pub transport: String,
    /// Source address and port.
    pub source: String,
    /// Destination address and port.
    pub destination: String,
    /// Selected outbound tag, or an empty string while pending.
    pub outbound: String,
    /// Matched route rule index, when a rule answered.
    pub rule: Option<usize>,
    /// Bytes uploaded on this flow.
    pub bytes_up: u64,
    /// Bytes downloaded on this flow.
    pub bytes_down: u64,
    /// Unix seconds when the flow started.
    pub started_at: i64,
    /// Route outcome classification.
    #[serde(default)]
    pub decision: FlowDecision,
    /// Best-effort application identity, when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<FlowAppView>,
    /// Best-effort application attribution state.
    #[serde(default)]
    pub attribution: FlowAttribution,
    /// Destination hostname from DNS or the requested proxy target, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Capture path that admitted the flow, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<FlowIngress>,
    /// Routing decision stage (`domain`, `ip`, `final`, etc.), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Whether the flow is active or recently closed.
    #[serde(default)]
    pub state: FlowState,
    /// Unix seconds when the flow closed, when closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<i64>,
    /// Close reason, when closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// Flow counts grouped by route decision outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDecisionCounts {
    /// Flows routed directly.
    #[serde(default)]
    pub direct: u64,
    /// Flows routed through a proxy/tunnel outbound.
    #[serde(default)]
    pub proxy: u64,
    /// Flows rejected by policy.
    #[serde(default)]
    pub blocked: u64,
    /// Flows admitted but not yet classified.
    #[serde(default)]
    pub pending: u64,
    /// Flows whose decision could not be observed.
    #[serde(default)]
    pub unknown: u64,
}

/// Upload and download byte totals for one outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FlowByteTotals {
    /// Uploaded bytes.
    #[serde(default)]
    pub up: u64,
    /// Downloaded bytes.
    #[serde(default)]
    pub down: u64,
}

/// Session byte totals split by route decision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FlowSessionBytes {
    /// Bytes carried by direct flows.
    #[serde(default)]
    pub direct: FlowByteTotals,
    /// Bytes carried by proxy/tunnel flows.
    #[serde(default)]
    pub proxy: FlowByteTotals,
    /// Blocked flows always carry zero bytes.
    #[serde(default)]
    pub blocked: FlowByteTotals,
    /// Bytes whose route decision could not be attributed.
    #[serde(default)]
    pub unknown: FlowByteTotals,
}

/// Active and session-level connection summaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionsSummary {
    /// Open flows right now, split by decision.
    #[serde(default)]
    pub active: FlowDecisionCounts,
    /// Admitted flows since the current connection session started, split by decision.
    #[serde(default)]
    pub session: FlowDecisionCounts,
    /// Bytes carried since the current connection session started, split by decision.
    #[serde(default)]
    pub session_bytes: FlowSessionBytes,
}

/// Bounded session usage aggregate for one app (or one unknown-attribution group).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUsageView {
    /// Resolved app identity without a per-flow PID, or absent for unknown attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<FlowAppView>,
    /// Best-effort attribution state for this group.
    #[serde(default)]
    pub attribution: FlowAttribution,
    /// Number of open flows for this group right now.
    pub active_flows: u64,
    /// Number of admitted flows for this group in the current session.
    pub session_flows: u64,
    /// Session bytes uploaded for this group.
    pub bytes_up: u64,
    /// Session bytes downloaded for this group.
    pub bytes_down: u64,
}

/// Current connection table snapshot and session summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionsResponse {
    /// Live connections ordered by id.
    pub connections: Vec<ConnectionView>,
    /// Total live connections.
    pub total: usize,
    /// Active runtime generation.
    pub generation: u64,
    /// Bounded recently closed flows, newest close first.
    #[serde(default)]
    pub recent: Vec<ConnectionView>,
    /// Active and session-level outcome summaries.
    #[serde(default)]
    pub summary: ConnectionsSummary,
    /// Bounded per-app session usage, sorted by total bytes descending.
    #[serde(default)]
    pub apps: Vec<AppUsageView>,
}

/// Cumulative traffic point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    /// Unix seconds of the snapshot.
    pub at: i64,
    /// Cumulative lifetime bytes uploaded.
    pub bytes_up: u64,
    /// Cumulative lifetime bytes downloaded.
    pub bytes_down: u64,
    /// Bytes uploaded in the current connection session.
    #[serde(default)]
    pub session_bytes_up: u64,
    /// Bytes downloaded in the current connection session.
    #[serde(default)]
    pub session_bytes_down: u64,
    /// Live connection count.
    pub active_connections: usize,
}

/// Lifetime traffic attributed to one profile/configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficProfileUsage {
    /// Profile/configuration name.
    pub profile: String,
    /// Lifetime bytes uploaded while this profile was active.
    pub bytes_up: u64,
    /// Lifetime bytes downloaded while this profile was active.
    pub bytes_down: u64,
}

/// Traffic consumed during one UTC calendar month.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficMonthUsage {
    /// Month key in `YYYY-MM` form (UTC).
    pub month: String,
    /// Total bytes uploaded during the month.
    pub bytes_up: u64,
    /// Total bytes downloaded during the month.
    pub bytes_down: u64,
    /// Per-profile/config breakdown for the month, sorted by total usage.
    pub profiles: Vec<TrafficProfileUsage>,
}

/// Complete traffic usage ledger: session, lifetime, per-profile and monthly breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficUsageResponse {
    /// Profile active for the current session, when connected.
    pub active_profile: Option<String>,
    /// Bytes uploaded in the current connection session.
    pub session_bytes_up: u64,
    /// Bytes downloaded in the current connection session.
    pub session_bytes_down: u64,
    /// Cumulative lifetime bytes uploaded.
    pub lifetime_bytes_up: u64,
    /// Cumulative lifetime bytes downloaded.
    pub lifetime_bytes_down: u64,
    /// Current UTC month key in `YYYY-MM` form.
    pub current_month: String,
    /// Lifetime usage per profile, sorted by total usage.
    pub profiles: Vec<TrafficProfileUsage>,
    /// Monthly totals and per-profile breakdowns, newest month first.
    pub months: Vec<TrafficMonthUsage>,
}

/// Traffic sample with computed rates for a stream line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSample {
    /// Unix seconds of the sample.
    pub at: i64,
    /// Aggregate bytes uploaded.
    pub bytes_up: u64,
    /// Aggregate bytes downloaded.
    pub bytes_down: u64,
    /// Upload rate in bytes per second since the previous sample.
    pub up_bps: u64,
    /// Download rate in bytes per second since the previous sample.
    pub down_bps: u64,
    /// Live connection count.
    pub active_connections: usize,
}

/// How a profile test reaches its server while another connection is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileTestPath {
    /// Use the physical network for the profile's server connection.
    Direct,
    /// Reach the profile's server through the active VPN.
    Vpn,
}

/// `POST /v1/tests` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TestRequest {
    /// Test kind: `url`, `latency`, `gaming_latency`, `ping`, `exit_ip`, `speed`, `tcp_download`,
    /// `tcp_upload`, `udp_download`, `udp_upload`, `dns`, `services` or `compound`.
    pub kind: String,
    /// Optional profile name for a network test. Dials it without switching sessions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Explicit path for a profile test on a connected session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_path: Option<ProfileTestPath>,
    /// Optional test URL (defaults to the testing setting).
    pub url: Option<String>,
    /// Optional timeout in seconds (defaults to the testing setting, max 120).
    pub timeout_secs: Option<u64>,
    /// Optional service checks (defaults to the testing setting).
    pub services: Vec<String>,
}

impl Default for TestRequest {
    fn default() -> Self {
        Self {
            kind: "url".to_string(),
            profile: None,
            network_path: None,
            url: None,
            timeout_secs: None,
            services: Vec::new(),
        }
    }
}

/// One service check result inside a network test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceResultView {
    /// Service check name.
    pub name: String,
    /// `pass`, `fail`, `unknown` or `cancelled`.
    pub status: String,
    /// Human-readable observation or limitation.
    pub detail: String,
}

/// Observable result of a network test job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestResultView {
    /// Whether this service request used an existing verified connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_connection: Option<bool>,
    /// Time to open the profile transport and send the target request header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u64>,
    /// Time after connector setup spent establishing verified HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<u64>,
    /// Request write through final response headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_ms: Option<u64>,
    /// Measured latency in milliseconds, when applicable.
    pub latency_ms: Option<u64>,
    /// HTTP status code, when an HTTP response was received.
    pub status_code: Option<u16>,
    /// Observed tunnel egress IP, when a STUN probe succeeded.
    pub exit_ip: Option<String>,
    /// Measured download throughput in bits per second, when applicable.
    pub download_bps: Option<u64>,
    /// Measured upload throughput in bits per second, when applicable.
    pub upload_bps: Option<u64>,
    /// Individual service check results.
    pub service_results: Vec<ServiceResultView>,
    /// Summary detail.
    pub detail: String,
}

/// State of one network test job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestJobView {
    /// Stable job identifier.
    pub id: u64,
    /// Requested test kind.
    pub kind: String,
    /// `queued`, `running`, `pass`, `fail`, `cancelled` or `unknown`.
    pub status: String,
    /// Unix seconds when queued.
    pub created_at: i64,
    /// Unix seconds when the worker started it.
    pub started_at: Option<i64>,
    /// Unix seconds when it reached a terminal status.
    pub finished_at: Option<i64>,
    /// Result details, when completed.
    pub result: Option<TestResultView>,
    /// Error summary, when failed or unknown.
    pub error: Option<String>,
}

/// Network test job list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestListResponse {
    /// Jobs ordered newest last.
    pub jobs: Vec<TestJobView>,
    /// Current bounded concurrency.
    pub concurrency: u8,
}

/// `POST /v1/outbounds/test` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundTestRequest {
    /// Outbound server hostname or IP address to dial.
    pub server: String,
    /// Outbound server port.
    pub port: u16,
    /// Optional timeout in seconds (1-10, defaults to 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

/// Result of one live outbound server reachability check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundTestResponse {
    /// Server hostname or IP address that was dialed.
    pub server: String,
    /// Server port that was dialed.
    pub port: u16,
    /// `reachable` when a TCP connection opened, or `failed`.
    pub status: String,
    /// Observed TCP connect latency in milliseconds when reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// Plain-language observation; never includes credentials.
    pub detail: String,
}

/// One rule tested during route trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTraceMatchView {
    /// Zero-based rule index.
    pub rule: usize,
    /// Outbound the rule selects.
    pub outbound: String,
    /// `domain`, `ip` or `final`.
    pub stage: String,
    /// `hit`, `miss` or `skipped`.
    pub result: String,
}

/// The matched group and its most recent real decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTraceBalancerView {
    /// Group tag matched by the trace.
    pub tag: String,
    /// Previous live selection. Read-only traces do not select a new member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_selection: Option<BalancerSelectionView>,
}

/// Detailed route trace for one flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTraceResponse {
    /// Queried target.
    pub target: String,
    /// Queried network.
    pub network: String,
    /// Queried port.
    pub port: u16,
    /// Router generation that answered.
    pub generation: u64,
    /// Rules evaluated, in order.
    pub matches: Vec<RouteTraceMatchView>,
    /// Selected outbound.
    pub outbound: String,
    /// Group information when the rule selected a balancer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balancer: Option<RouteTraceBalancerView>,
    /// Matched rule index, when a rule answered.
    pub rule: Option<usize>,
    /// `domain`, `ip` or `final`.
    pub stage: String,
    /// Whether the final outbound answered instead of a rule.
    pub final_answer: bool,
    /// Candidate rules offered to evaluation.
    pub candidates: usize,
    /// Rules actually compared.
    pub rules_checked: usize,
}

/// `POST /v1/dns/query` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsQueryRequest {
    /// Domain name to resolve.
    pub name: String,
    /// Record type: `A` or `AAAA` (default `A`).
    #[serde(default)]
    pub qtype: Option<String>,
}

/// `POST /v1/dns/probe` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProbeRequest {
    /// Per-endpoint timeout in seconds; defaults to 5 and is clamped to 1..=15.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Result of probing one public encrypted DNS endpoint through the active outbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEndpointProbeView {
    /// Provider identifier: `cloudflare`, `quad9` or `google`.
    pub provider: String,
    /// Provider display name.
    pub label: String,
    /// Protocol: `doh` or `dot`.
    pub protocol: String,
    /// Endpoint address.
    pub endpoint: String,
    /// `reachable` or `failed`.
    pub status: String,
    /// Round-trip time in milliseconds when reachable.
    pub latency_ms: Option<u64>,
    /// Plain-language result or failure detail.
    pub detail: String,
}

/// Result of probing public encrypted DNS resolvers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProbeResponse {
    /// Endpoint probe results in provider order (DoH and DoT for each provider).
    pub probes: Vec<DnsEndpointProbeView>,
}

/// Result of one DNS query through the active runtime pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueryResponse {
    /// Queried name.
    pub name: String,
    /// Queried record type.
    pub qtype: String,
    /// `ok`, `blocked` or `error`.
    pub status: String,
    /// Resolved addresses.
    pub answers: Vec<String>,
    /// Answer source such as `cache` or `upstream`.
    pub source: Option<String>,
    /// Resolver tag that answered.
    pub server: Option<String>,
    /// Error or block detail.
    pub detail: Option<String>,
    /// Cache entries after the query.
    pub cache_entries: usize,
    /// Routing outbound selected for the queried name.
    #[serde(default)]
    pub route_outbound: Option<String>,
    /// Matched routing rule index, when a rule answered.
    #[serde(default)]
    pub route_rule: Option<usize>,
    /// Routing decision stage: `domain`, `ip` or `final`.
    #[serde(default)]
    pub route_stage: Option<String>,
    /// Resolver address that answered, when a resolver served the query.
    #[serde(default)]
    pub resolver_address: Option<String>,
    /// Resolver path: `local`, `tunnel` or `blocked`.
    #[serde(default)]
    pub resolver_path: Option<String>,
    /// Query duration in milliseconds.
    #[serde(default)]
    pub latency_ms: u64,
}

/// Local mixed proxy status for system-proxy mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatusResponse {
    /// Whether the local mixed inbound is listening.
    pub running: bool,
    /// Configured connection mode (`tun`, `tun+system-proxy`, `tun+local-proxy`, `system-proxy`, `local-proxy`, `optimizer` or `native`).
    pub mode: String,
    /// Bound listen address, when running.
    pub bind: Option<String>,
    /// Bound port, when running.
    pub port: Option<u16>,
    /// Supported local proxy protocols.
    pub protocols: Vec<String>,
    /// Human-readable status or limitation.
    pub detail: String,
}

/// `PUT /v1/profiles/{name}` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    /// Replacement JSONC configuration document.
    pub source: String,
}

/// `POST /v1/profiles/format` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatProfileRequest {
    /// JSONC source to format canonically.
    pub source: String,
}

/// Canonically formatted JSONC document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatProfileResponse {
    /// Formatted output.
    pub formatted: String,
    /// Whether formatting changed the input.
    pub changed: bool,
}

/// One address assigned to an interface in the live OS network map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAddressView {
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// Address text.
    pub address: String,
    /// Prefix length, when the platform reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
    /// Address scope such as `global`, `link-local` or `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// One interface in the live OS network map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterfaceView {
    /// Interface name, for example `en0`, `wlan0` or `Ethernet`.
    pub name: String,
    /// Hardware port or adapter description when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `loopback`, `tunnel`, `wireless`, `wired`, `virtual` or `other`.
    pub kind: String,
    /// Whether the interface reports up/active state.
    pub up: bool,
    /// Link-layer address when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    /// Interface MTU when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Assigned addresses.
    #[serde(default)]
    pub addresses: Vec<NetworkAddressView>,
}

/// One route table entry in the live OS network map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRouteView {
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// Destination prefix or `default`.
    pub destination: String,
    /// Gateway or next hop when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Interface associated with the route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Route metric when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// Route flags or protocol markers.
    #[serde(default)]
    pub flags: Vec<String>,
}

/// Resolver configuration in the live OS network map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDnsView {
    /// Nameservers in resolution order.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Search domains.
    #[serde(default)]
    pub search_domains: Vec<String>,
    /// Where the DNS data came from.
    #[serde(default)]
    pub source: String,
}

/// System proxy configuration in the live OS network map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProxyView {
    /// HTTP proxy URL when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<String>,
    /// HTTPS proxy URL when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_proxy: Option<String>,
    /// SOCKS proxy URL when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_proxy: Option<String>,
    /// PAC configuration URL when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_config_url: Option<String>,
    /// Proxy bypass entries.
    #[serde(default)]
    pub bypass: Vec<String>,
    /// Where the proxy data came from.
    #[serde(default)]
    pub source: String,
}

/// One third-party VPN, proxy core or proxy panel detected on the host OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedAppView {
    /// Stable detector identifier, for example `xray-core` or `sing-box`.
    pub id: String,
    /// Display name of the detected software.
    pub name: String,
    /// Category: `proxy-core`, `vpn-client` or `proxy-panel`.
    pub kind: String,
    /// Whether a matching process is running now.
    pub running: bool,
    /// Running process identifiers attributed to the software.
    #[serde(default)]
    pub pids: Vec<u32>,
    /// Local listening ports attributed to the software.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Executable, application bundle or service path when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// How the software was found: `process`, `port`, `app`, `service` or `binary`.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Plain-language evidence lines shown to the user.
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// One potential conflict between detected third-party software and ordonnanz.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConflictView {
    /// Stable conflict code: `system-proxy`, `port-conflict` or `tunnel-interface`.
    pub code: String,
    /// `warning` or `info`.
    pub severity: String,
    /// Detected app identifier when the conflict belongs to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Detected app display name when the conflict belongs to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    /// Technical detail such as address, port or interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Plain-language summary of the conflict and what it may affect.
    pub summary: String,
}

/// One orphaned leftover from a crashed or removed third-party VPN/proxy tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanFindingView {
    /// `process`, `system-proxy` or `tunnel-route`.
    pub kind: String,
    /// Short factual target: process name, `127.0.0.1:10809` or interface name.
    pub target: String,
    /// Process identifier for process orphans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Path or endpoint detail when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// `removable`, `protected` or `manual`.
    pub status: String,
    /// Running client or installed software that owns or relates to it, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Plain-language explanation of why it is an orphan or why it is kept.
    pub reason: String,
}

/// Exact findings selected by the user from a recent network map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanCleanupRequest {
    /// Findings to re-check before attempting cleanup.
    pub targets: Vec<OrphanFindingView>,
}

/// Result for one selected finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanCleanupAction {
    /// Kind of finding.
    pub kind: String,
    /// Factual process name, endpoint or interface name.
    pub target: String,
    /// `stop_requested`, `cleared`, `skipped` or `failed`.
    pub result: String,
    /// Plain-language detail.
    pub detail: String,
}

/// Results of the user-requested cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanCleanupResponse {
    /// One result per selected finding.
    pub actions: Vec<OrphanCleanupAction>,
}

/// One profile found in another VPN or proxy client's data folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSourceProfileView {
    /// Stable profile identifier inside the source (row id or file name).
    pub id: String,
    /// Display name stored by the source client.
    pub name: String,
    /// Source profile type as stored by the client, for example `vless`.
    pub kind: String,
    /// Whether ordonnanz can convert this entry into a profile.
    pub importable: bool,
    /// Plain-language explanation of the mapping, loss notes or why it is unsupported.
    pub detail: String,
}

/// One detected third-party client data source whose profiles can be imported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSourceView {
    /// Stable source identifier: `throne` or `nekoray`.
    pub id: String,
    /// Display name of the source client.
    pub name: String,
    /// Data folder or database path that was read.
    pub path: String,
    /// Profiles found in the source.
    #[serde(default)]
    pub profiles: Vec<ImportSourceProfileView>,
    /// Whether standalone source files can be deleted after a successful import.
    pub delete_source_supported: bool,
    /// Plain-language note explaining source deletion support or its limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_source_note: Option<String>,
}

/// Detected importable client data sources and partial-read notes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSourcesResponse {
    /// Detected sources.
    #[serde(default)]
    pub sources: Vec<ImportSourceView>,
    /// Missing files, permissions or partial-read notes.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// `POST /v1/import/clients` body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportFromClientRequest {
    /// Source identifier from `GET /v1/import/sources`.
    pub source_id: String,
    /// Source profile identifiers to import; empty imports every importable profile.
    #[serde(default)]
    pub profile_ids: Vec<String>,
    /// Delete standalone source profile files after a successful import (opt-in, irreversible).
    #[serde(default)]
    pub delete_source: bool,
}

/// Outcome of one source profile during client import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedClientProfileView {
    /// Source profile identifier.
    pub source_profile_id: String,
    /// Source profile display name.
    pub source_name: String,
    /// Result: `imported`, `skipped` or `failed`.
    pub status: String,
    /// Created ordonnanz profile name when imported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// Human-readable detail or loss summary.
    pub detail: String,
}

/// Result of importing profiles from one third-party client source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFromClientResponse {
    /// Source identifier processed.
    pub source_id: String,
    /// One entry per considered source profile.
    #[serde(default)]
    pub profiles: Vec<ImportedClientProfileView>,
    /// Source files deleted because `delete_source` was requested and the import succeeded.
    #[serde(default)]
    pub deleted_files: Vec<String>,
    /// Honest notes about kept files or partial failures.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Live operating-system network map for Routing System.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMapResponse {
    /// `macos`, `linux` or `windows`.
    pub platform: String,
    /// Host name.
    pub hostname: String,
    /// Unix seconds when the map was collected.
    pub generated_at: i64,
    /// Default-route entries.
    #[serde(default)]
    pub default_routes: Vec<NetworkRouteView>,
    /// Network interfaces and addresses.
    #[serde(default)]
    pub interfaces: Vec<NetworkInterfaceView>,
    /// Routing table entries.
    #[serde(default)]
    pub routes: Vec<NetworkRouteView>,
    /// Resolver configuration.
    #[serde(default)]
    pub dns: NetworkDnsView,
    /// System proxy configuration.
    #[serde(default)]
    pub proxy: NetworkProxyView,
    /// Third-party VPN, proxy core or proxy panel software detected on the host.
    #[serde(default)]
    pub detected_apps: Vec<DetectedAppView>,
    /// Potential conflicts between detected third-party software and ordonnanz.
    #[serde(default)]
    pub conflicts: Vec<NetworkConflictView>,
    /// Orphaned leftovers from crashed or removed third-party VPN/proxy tools.
    #[serde(default)]
    pub orphans: Vec<OrphanFindingView>,
    /// Missing tools, permission failures or partial-collection notes.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// One built-in bypass profile preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassPresetView {
    /// Stable preset id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// What the preset routes directly or blocks.
    pub description: String,
    /// Remote bypass profile source URL.
    pub source_url: String,
}

/// Available bypass presets and accepted formats.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassCatalogResponse {
    /// Built-in presets.
    pub presets: Vec<BypassPresetView>,
    /// Accepted source formats.
    pub formats: Vec<String>,
}

/// Request to download and expand one bypass profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassResolveRequest {
    /// Built-in preset id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Custom URL, encoded route link or inline profile JSON/array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Base configuration document whose route rules/final are replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_config: Option<serde_json::Value>,
    /// Apply the validated resulting configuration; defaults to false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply: Option<bool>,
    /// Allow private/loopback source URLs (for local mirrors/tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private: Option<bool>,
}

/// One expanded rule-set summary from a bypass profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassRuleSetView {
    /// Rule-set tag or derived URL tag.
    pub tag: String,
    /// Remote source URL.
    pub source: String,
    /// Exact-domain count.
    pub domains: usize,
    /// Domain-suffix count.
    pub suffixes: usize,
    /// Keyword count.
    pub keywords: usize,
    /// CIDR count.
    pub cidrs: usize,
}

/// Result of resolving one bypass profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassResolveResponse {
    /// Profile display name.
    pub name: String,
    /// Redacted source label (preset id or host).
    pub source_label: String,
    /// Resulting full configuration document.
    pub config: serde_json::Value,
    /// Number of converted route rules.
    pub rule_count: usize,
    /// Number of expanded rule-sets.
    pub rule_set_count: usize,
    /// Expanded rule-set details.
    pub rule_sets: Vec<BypassRuleSetView>,
    /// Rules skipped because they only affect DNS hijacking/sniffing.
    pub skipped_rules: usize,
    /// Whether the resulting configuration validates.
    pub valid: bool,
    /// Whether the configuration was applied.
    pub applied: bool,
    /// Current configuration generation.
    pub generation: u64,
    /// Validation diagnostics.
    pub diagnostics: Vec<DiagnosticView>,
}

/// Background bypass download/apply job status for progress polling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassJobView {
    /// Job identifier.
    pub id: u64,
    /// `running` or `completed` or `error`.
    pub status: String,
    /// Current stage key.
    pub stage: String,
    /// Human-readable status message.
    pub message: String,
    /// Overall progress percentage (0..=100).
    pub progress: u8,
    /// Completed rule-set file downloads.
    pub downloaded_files: usize,
    /// Total bytes received from remote sources.
    pub downloaded_bytes: u64,
    /// Completed result once status is `completed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<BypassResolveResponse>,
    /// Redacted error once status is `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Unix seconds when the job started.
    pub started_at: i64,
    /// Unix seconds when the job finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<i64>,
}

pub use crate::backup_crypto::apply_backup_sections;

/// One endpoint in the control socket API schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointSpec {
    /// HTTP method.
    pub method: &'static str,
    /// Versioned path.
    pub path: &'static str,
    /// Request body schema name, or `none`.
    pub request: &'static str,
    /// Response schema name.
    pub response: &'static str,
}

/// Owner-only handoff command. The daemon always chooses its own executable.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveUpdateRequest {
    /// Random transaction identifier shared by the installer steps.
    pub transaction: String,
    /// Prepare, abort, or the expected installed worker version.
    pub action: String,
}

impl LiveUpdateRequest {
    fn valid(&self) -> bool {
        self.transaction.len() == 32
            && self.transaction.bytes().all(|b| b.is_ascii_hexdigit())
            && (matches!(self.action.as_str(), "prepare" | "abort")
                || (self.action.len() <= 54
                    && self.action.starts_with(|c: char| c.is_ascii_digit())
                    && self
                        .action
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))))
    }
}

/// The complete endpoint schema, pinned by `tests/fixtures/daemon/control-api.json`.
pub const ENDPOINTS: &[EndpointSpec] = &[
    EndpointSpec {
        method: "GET",
        path: "/v1/status",
        request: "none",
        response: "StatusResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/live-update",
        request: "LiveUpdateRequest",
        response: "bool",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/up",
        request: "UpRequest",
        response: "StatusResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/down",
        request: "DownRequest",
        response: "StatusResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/apply",
        request: "ApplyRequest",
        response: "ApplyResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/profiles",
        request: "none",
        response: "ProfileView[]",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/profiles/groups",
        request: "none",
        response: "ProfileGroupsResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/profiles/groups",
        request: "ProfileGroupRequest",
        response: "ProfileGroupsResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/profiles/{name}/group",
        request: "ProfileGroupRequest",
        response: "ProfileView",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/profiles/import",
        request: "ImportRequest",
        response: "ImportResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/profiles/preview-link",
        request: "CheckRequest",
        response: "ProfileLinkPreview",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/profiles/{name}",
        request: "none",
        response: "deleted",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/profiles/check",
        request: "CheckRequest",
        response: "CheckResponse",
    },
    EndpointSpec {
        method: "PUT",
        path: "/v1/profiles/{name}",
        request: "UpdateProfileRequest",
        response: "ImportResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/profiles/format",
        request: "FormatProfileRequest",
        response: "FormatProfileResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/profiles/{name}/export",
        request: "none (query: format)",
        response: "ExportResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/subscriptions",
        request: "none",
        response: "SubscriptionListResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/subscriptions",
        request: "CreateSubscriptionRequest",
        response: "SubscriptionView",
    },
    EndpointSpec {
        method: "PUT",
        path: "/v1/subscriptions/{name}",
        request: "UpdateSubscriptionRequest",
        response: "SubscriptionView",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/subscriptions/{name}",
        request: "none",
        response: "SubscriptionListResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/subscriptions/{name}/update",
        request: "none",
        response: "SubscriptionUpdateResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/subscriptions/{name}/cancel",
        request: "none",
        response: "SubscriptionCancelResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/subscriptions/{name}/reveal",
        request: "none",
        response: "SubscriptionUrlRevealResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/settings",
        request: "none",
        response: "SettingsResponse",
    },
    EndpointSpec {
        method: "PUT",
        path: "/v1/settings",
        request: "SettingsDocument",
        response: "SettingsResponse",
    },
    EndpointSpec {
        method: "PUT",
        path: "/v1/settings/security/tip",
        request: "SecurityTipUpdate",
        response: "SettingsResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/settings/reset",
        request: "none",
        response: "SettingsResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/settings/backup",
        request: "none",
        response: "SettingsBackup",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/settings/backup",
        request: "SettingsBackupRequest",
        response: "SettingsBackupDocument",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/settings/restore",
        request: "SettingsRestoreRequest",
        response: "SettingsResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/system/monitoring",
        request: "none",
        response: "SystemMonitoringResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routing/config",
        request: "none",
        response: "RoutingConfigResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/settings/capabilities",
        request: "none",
        response: "SettingsCapabilitiesResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/traffic",
        request: "none",
        response: "TrafficSnapshot",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/traffic/usage",
        request: "none",
        response: "TrafficUsageResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/gaming",
        request: "none",
        response: "GamingStatus",
    },
    EndpointSpec {
        method: "PUT",
        path: "/v1/gaming",
        request: "GamingOptions",
        response: "GamingStatus",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/connections",
        request: "none",
        response: "ConnectionsResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/stream/status",
        request: "none (query: interval_ms, limit)",
        response: "StatusResponse NDJSON stream",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/stream/logs",
        request: "none (query: since, follow, interval_ms, limit)",
        response: "LogEntry NDJSON stream",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/stream/events",
        request: "none (query: since, follow, interval_ms, limit)",
        response: "EventEntry NDJSON stream",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/stream/traffic",
        request: "none (query: interval_ms, limit)",
        response: "TrafficSample NDJSON stream",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/stream/connections",
        request: "none (query: interval_ms, limit)",
        response: "ConnectionsResponse NDJSON stream",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/proxy",
        request: "none",
        response: "ProxyStatusResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/tests",
        request: "none",
        response: "TestListResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/tests",
        request: "TestRequest",
        response: "TestJobView",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/tests/{id}",
        request: "none",
        response: "TestJobView",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/tests/{id}/cancel",
        request: "none",
        response: "TestJobView",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/outbounds/test",
        request: "OutboundTestRequest",
        response: "OutboundTestResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routes/resolve",
        request: "none (query: target, network, port)",
        response: "RouteResolveResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routes/trace",
        request: "none (query: target, network, port)",
        response: "RouteTraceResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routes/balancers",
        request: "none",
        response: "BalancerStatusResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/network/map",
        request: "none",
        response: "NetworkMapResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/network/orphans/cleanup",
        request: "OrphanCleanupRequest",
        response: "OrphanCleanupResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/import/sources",
        request: "none",
        response: "ImportSourcesResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/import/clients",
        request: "ImportFromClientRequest",
        response: "ImportFromClientResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routing/bypass/catalog",
        request: "none",
        response: "BypassCatalogResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/routing/bypass",
        request: "BypassResolveRequest",
        response: "BypassResolveResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/routing/bypass/jobs",
        request: "BypassResolveRequest",
        response: "BypassJobView",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routing/bypass/jobs/{id}",
        request: "none",
        response: "BypassJobView",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/dns",
        request: "none",
        response: "DnsStatusResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/dns/query",
        request: "DnsQueryRequest",
        response: "DnsQueryResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/dns/flush",
        request: "none",
        response: "DnsFlushResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/dns/probe",
        request: "DnsProbeRequest",
        response: "DnsProbeResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/dns/preferences",
        request: "DnsPreferencesRequest",
        response: "DnsStatusResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/probe",
        request: "ProbeRequest",
        response: "ProbeResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/logs",
        request: "none (query: follow, since)",
        response: "LogEntry NDJSON",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/routing/logs",
        request: "none (query: since)",
        response: "RoutingLogEntry NDJSON",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/logs/clear",
        request: "none",
        response: "LogClearResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/routing/logs/clear",
        request: "none",
        response: "LogClearResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/events",
        request: "none",
        response: "EventEntry NDJSON",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/events/clear",
        request: "none",
        response: "LogClearResponse",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/spans",
        request: "none",
        response: "FlowSpan[]",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/stream/spans",
        request: "none (query: interval_ms, limit)",
        response: "FlowSpan[] NDJSON stream",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/recovery",
        request: "none",
        response: "RecoveryStatusResponse",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/recovery/preflight",
        request: "RecoveryPreflightRequest",
        response: "PreflightReport",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/recovery/diagnose",
        request: "RecoveryPreflightRequest",
        response: "PreflightReport",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/recovery/confirm",
        request: "RecoveryConfirmRequest",
        response: "RecoveryReport",
    },
];

/// Stateful operations behind the socket; transport and auth stay in this module.
pub trait DaemonBackend: Send + Sync {
    /// Current status.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn status(&self) -> Result<StatusResponse, DaemonError>;
    /// Attempt a local installer transition. Unsupported backends refuse it.
    fn live_update(&self, _request: &LiveUpdateRequest) -> bool {
        false
    }
    /// Activate a profile / bring the runtime up.
    ///
    /// # Errors
    ///
    /// Returns an API error when the profile is missing or invalid.
    fn up(&self, request: UpRequest) -> Result<StatusResponse, DaemonError>;
    /// Tear the runtime down.
    ///
    /// # Errors
    ///
    /// Returns an API error when teardown fails.
    fn down(&self, request: DownRequest) -> Result<StatusResponse, DaemonError>;
    /// Latest Auto Recovery report and pending confirmation state.
    ///
    /// # Errors
    ///
    /// Returns an API error when recovery state cannot be read.
    fn recovery_status(&self) -> Result<crate::recovery::RecoveryStatusResponse, DaemonError> {
        Ok(crate::recovery::RecoveryStatusResponse::default())
    }
    /// Read-only preflight prediction for a connection mode context.
    ///
    /// # Errors
    ///
    /// Returns an API error when the snapshot cannot be collected.
    fn recovery_preflight(
        &self,
        _request: crate::recovery::RecoveryPreflightRequest,
    ) -> Result<crate::recovery::PreflightReport, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "Auto Recovery preflight is unavailable in this backend",
            None,
            4,
        ))
    }
    /// Read-only diagnosis of the current connection context.
    ///
    /// # Errors
    ///
    /// Returns an API error when diagnosis cannot run.
    fn recovery_diagnose(
        &self,
        _request: crate::recovery::RecoveryPreflightRequest,
    ) -> Result<crate::recovery::PreflightReport, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "Auto Recovery diagnosis is unavailable in this backend",
            None,
            4,
        ))
    }
    /// Confirm and apply one pending recovery finding.
    ///
    /// # Errors
    ///
    /// Returns an API error when the token or attempted repair is invalid.
    fn recovery_confirm(
        &self,
        _request: crate::recovery::RecoveryConfirmRequest,
    ) -> Result<crate::recovery::RecoveryReport, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "Auto Recovery confirmation is unavailable in this backend",
            None,
            4,
        ))
    }
    /// Whether a macOS Network Extension provider owns tunnel activation.
    ///
    /// Defaults to false for control-plane-only and test backends.
    fn ne_session_mode(&self) -> bool {
        false
    }
    /// Attach the daemon to the signed macOS Network Extension provider XPC endpoint.
    ///
    /// Defaults to `ENOTSUP` for backends without a macOS provider channel.
    ///
    /// # Errors
    ///
    /// Returns an API error when native mode is inactive or the XPC attach fails.
    fn ne_attach(self: Arc<Self>) -> Result<StatusResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "macOS Network Extension XPC attach is not supported by this backend",
            None,
            4,
        ))
    }
    /// Validate and optionally apply a configuration document.
    ///
    /// # Errors
    ///
    /// Returns an API error for malformed requests.
    fn apply(&self, request: ApplyRequest) -> Result<ApplyResponse, DaemonError>;
    /// List profiles.
    ///
    /// # Errors
    ///
    /// Returns an API error when the profile directory cannot be listed.
    fn profiles(&self) -> Result<Vec<ProfileView>, DaemonError>;
    /// List profile groups.
    ///
    /// # Errors
    ///
    /// Returns an API error when groups cannot be read.
    fn profile_groups(&self) -> Result<ProfileGroupsResponse, DaemonError>;
    /// Create an empty profile group.
    ///
    /// # Errors
    ///
    /// Returns an API error for an invalid or duplicate group name.
    fn create_profile_group(
        &self,
        request: ProfileGroupRequest,
    ) -> Result<ProfileGroupsResponse, DaemonError>;
    /// Assign a profile to a group.
    ///
    /// # Errors
    ///
    /// Returns an API error when the profile or group is invalid or missing.
    fn assign_profile_group(
        &self,
        profile: &str,
        request: ProfileGroupRequest,
    ) -> Result<ProfileView, DaemonError>;
    /// Import a share link or configuration document.
    ///
    /// # Errors
    ///
    /// Returns an API error for malformed links, invalid names or conflicts.
    fn import_profile(&self, request: ImportRequest) -> Result<ImportResponse, DaemonError>;
    /// Parse a share link for a profile draft without writing a file.
    ///
    /// # Errors
    ///
    /// Returns an API error if the backend cannot parse the link.
    fn preview_profile_link(
        &self,
        _request: CheckRequest,
    ) -> Result<ProfileLinkPreview, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "profile link preview is unavailable",
            None,
            4,
        ))
    }
    /// Delete an inactive local profile.
    ///
    /// # Errors
    ///
    /// Returns an API error if the profile is protected, missing, or cannot be deleted.
    fn delete_profile(&self, _name: &str) -> Result<(), DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "profile deletion is unavailable",
            None,
            4,
        ))
    }
    /// Detect importable third-party VPN/proxy client data sources on this host.
    ///
    /// # Errors
    ///
    /// Returns an API error when source discovery is unavailable in this backend.
    fn import_sources(&self) -> Result<ImportSourcesResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "client profile import is not available in this backend",
            None,
            4,
        ))
    }
    /// Import profiles from one detected third-party client source.
    ///
    /// # Errors
    ///
    /// Returns an API error when the request is invalid or the source cannot be read.
    fn import_from_client(
        &self,
        request: ImportFromClientRequest,
    ) -> Result<ImportFromClientResponse, DaemonError> {
        let _ = request;
        Err(DaemonError::new(
            "ENOTSUP",
            "client profile import is not available in this backend",
            None,
            4,
        ))
    }
    /// Check a configuration document without writing it.
    ///
    /// # Errors
    ///
    /// Returns an API error when the request is malformed.
    fn check_profile_source(&self, request: CheckRequest) -> Result<CheckResponse, DaemonError>;
    /// Validate and atomically replace an existing profile file.
    ///
    /// # Errors
    ///
    /// Returns an API error when the profile is missing or cannot be written.
    fn update_profile(
        &self,
        name: &str,
        request: UpdateProfileRequest,
    ) -> Result<ImportResponse, DaemonError>;
    /// Format a JSONC profile document without writing it.
    ///
    /// # Errors
    ///
    /// Returns an API error when the document cannot be parsed.
    fn format_profile_source(
        &self,
        request: FormatProfileRequest,
    ) -> Result<FormatProfileResponse, DaemonError>;
    /// Export a profile as a share link or configuration document.
    ///
    /// # Errors
    ///
    /// Returns an API error when the profile is missing or cannot be exported.
    fn export_profile(&self, name: &str, format: &str) -> Result<ExportResponse, DaemonError>;
    /// List subscriptions.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn subscriptions(&self) -> Result<SubscriptionListResponse, DaemonError>;
    /// Add a subscription.
    ///
    /// # Errors
    ///
    /// Returns an API error for an invalid URL, name, interval or filter.
    fn create_subscription(
        &self,
        request: CreateSubscriptionRequest,
    ) -> Result<SubscriptionView, DaemonError>;
    /// Update a subscription's settings.
    ///
    /// # Errors
    ///
    /// Returns an API error when the subscription is missing or settings are invalid.
    fn update_subscription(
        &self,
        name: &str,
        request: UpdateSubscriptionRequest,
    ) -> Result<SubscriptionView, DaemonError>;
    /// Delete a subscription and its profiles.
    ///
    /// # Errors
    ///
    /// Returns an API error when the subscription is missing.
    fn delete_subscription(&self, name: &str) -> Result<SubscriptionListResponse, DaemonError>;
    /// Fetch one subscription now.
    ///
    /// # Errors
    ///
    /// Returns an API error when the subscription is missing or has no URL.
    fn update_subscription_now(
        &self,
        name: &str,
    ) -> Result<SubscriptionUpdateResponse, DaemonError>;
    /// Cancel an in-flight subscription update.
    ///
    /// # Errors
    ///
    /// Returns an API error when the subscription is missing.
    fn cancel_subscription_update(
        &self,
        name: &str,
    ) -> Result<SubscriptionCancelResponse, DaemonError>;
    /// Reveal one subscription provider URL to the local owner on demand.
    ///
    /// # Errors
    ///
    /// Returns an API error when the subscription is missing or unavailable.
    fn reveal_subscription_url(
        &self,
        _name: &str,
    ) -> Result<SubscriptionUrlRevealResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "subscription URL reveal is unavailable in this backend",
            None,
            4,
        ))
    }
    /// Read settings and capability flags.
    ///
    /// # Errors
    ///
    /// Returns an API error when settings cannot be read.
    fn settings(&self) -> Result<SettingsResponse, DaemonError>;
    /// Validate and persist settings.
    ///
    /// # Errors
    ///
    /// Returns an API error when a setting is invalid.
    fn update_settings(&self, settings: SettingsDocument) -> Result<SettingsResponse, DaemonError>;
    /// Update one user's security tip preference.
    ///
    /// # Errors
    /// Returns an API error if the tip ID is unknown or persistence fails.
    fn update_security_tip(
        &self,
        _update: SecurityTipUpdate,
    ) -> Result<SettingsResponse, DaemonError> {
        Err(DaemonError::invalid(
            "security tip preferences are unavailable",
        ))
    }
    /// Reset settings to defaults.
    ///
    /// # Errors
    ///
    /// Returns an API error when defaults cannot be persisted.
    fn reset_settings(&self) -> Result<SettingsResponse, DaemonError>;
    /// Export a settings backup, including secret fields only when requested.
    ///
    /// # Errors
    ///
    /// Returns an API error when the backup cannot be created.
    fn backup_settings(&self, include_secrets: bool) -> Result<SettingsBackup, DaemonError>;
    /// Validate and restore a settings backup atomically.
    ///
    /// # Errors
    ///
    /// Returns an API error when the backup is invalid or unsupported.
    fn restore_settings(&self, backup: SettingsBackup) -> Result<SettingsResponse, DaemonError>;
    /// Read the currently applied routing/configuration document and generation.
    ///
    /// # Errors
    ///
    /// Returns an API error when the applied document cannot be read.
    fn routing_config(&self) -> Result<RoutingConfigResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "routing configuration readback is not available in this backend",
            None,
            4,
        ))
    }
    /// Collect the storage/configuration and per-component resource snapshot.
    ///
    /// # Errors
    ///
    /// Returns an API error when monitoring collection is unavailable.
    fn system_monitoring(&self) -> Result<SystemMonitoringResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "system monitoring is not available in this backend",
            None,
            4,
        ))
    }
    /// Read backend capability flags.
    ///
    /// # Errors
    ///
    /// Returns an API error when capabilities cannot be read.
    fn settings_capabilities(&self) -> Result<SettingsCapabilitiesResponse, DaemonError>;
    /// Current cumulative traffic snapshot with session totals.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn traffic(&self) -> Result<TrafficSnapshot, DaemonError>;
    /// Session, lifetime, per-profile and monthly traffic usage ledger.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn traffic_usage(&self) -> Result<TrafficUsageResponse, DaemonError> {
        Ok(TrafficUsageResponse {
            active_profile: None,
            session_bytes_up: 0,
            session_bytes_down: 0,
            lifetime_bytes_up: 0,
            lifetime_bytes_down: 0,
            current_month: String::new(),
            profiles: Vec::new(),
            months: Vec::new(),
        })
    }
    /// Current live connection table.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn connections(&self) -> Result<ConnectionsResponse, DaemonError>;
    /// Read or change local game scheduling for this daemon.
    ///
    /// # Errors
    /// Returns an error when the backend has no gaming support.
    fn gaming(&self, _options: Option<GamingOptions>) -> Result<serde_json::Value, DaemonError> {
        Err(DaemonError::invalid("gaming unavailable"))
    }

    /// List network test jobs.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn tests(&self) -> Result<TestListResponse, DaemonError>;
    /// Queue one network test.
    ///
    /// # Errors
    ///
    /// Returns an API error for invalid request parameters.
    fn create_test(&self, request: TestRequest) -> Result<TestJobView, DaemonError>;
    /// Fetch one network test job.
    ///
    /// # Errors
    ///
    /// Returns an API error when the job does not exist.
    fn test_job(&self, id: u64) -> Result<TestJobView, DaemonError>;
    /// Cancel one queued or running network test.
    ///
    /// # Errors
    ///
    /// Returns an API error when the job does not exist.
    fn cancel_test(&self, id: u64) -> Result<TestJobView, DaemonError>;
    /// Local mixed proxy status.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn proxy_status(&self) -> Result<ProxyStatusResponse, DaemonError>;
    /// Live operating-system network map.
    ///
    /// # Errors
    ///
    /// Returns an API error when the platform collector is unavailable.
    fn network_map(&self) -> Result<NetworkMapResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "OS network map collection is not available in this backend",
            None,
            4,
        ))
    }
    /// Re-check and clean the exact orphan findings selected by the user.
    ///
    /// # Errors
    ///
    /// Returns an API error if cleanup is unavailable or cannot run safely.
    fn cleanup_orphans(
        &self,
        _request: OrphanCleanupRequest,
    ) -> Result<OrphanCleanupResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "Orphan cleanup is unavailable in this backend",
            None,
            4,
        ))
    }
    /// Built-in bypass profile presets.
    ///
    /// # Errors
    ///
    /// Returns an API error when the catalog cannot be produced.
    fn bypass_catalog(&self) -> Result<BypassCatalogResponse, DaemonError> {
        Ok(BypassCatalogResponse::default())
    }
    /// Resolve and optionally apply one bypass profile.
    ///
    /// # Errors
    ///
    /// Returns an API error when the source is invalid, unreachable or the resulting
    /// configuration cannot be validated.
    fn resolve_bypass(
        &self,
        request: BypassResolveRequest,
    ) -> Result<BypassResolveResponse, DaemonError> {
        let _ = request;
        Err(DaemonError::new(
            "ENOTSUP",
            "bypass profile downloads are not available in this backend",
            None,
            4,
        ))
    }
    /// Start one asynchronous bypass download/apply job.
    ///
    /// # Errors
    ///
    /// Returns an API error for invalid request parameters.
    fn start_bypass_job(
        &self,
        request: BypassResolveRequest,
    ) -> Result<BypassJobView, DaemonError> {
        let _ = request;
        Err(DaemonError::new(
            "ENOTSUP",
            "bypass job downloads are not available in this backend",
            None,
            4,
        ))
    }
    /// Read one bypass job's progress and result.
    ///
    /// # Errors
    ///
    /// Returns an API error when the job id is unknown.
    fn bypass_job(&self, id: u64) -> Result<BypassJobView, DaemonError> {
        let _ = id;
        Err(DaemonError::new(
            "ENOTSUP",
            "bypass job downloads are not available in this backend",
            None,
            4,
        ))
    }
    /// Resolve a flow against the active router.
    ///
    /// # Errors
    ///
    /// Returns an API error when no runtime is active.
    fn resolve_route(&self, query: RouteResolveQuery) -> Result<RouteResolveResponse, DaemonError>;
    /// Trace a flow through the active router.
    ///
    /// # Errors
    ///
    /// Returns an API error when no runtime is active.
    fn resolve_route_trace(
        &self,
        query: RouteResolveQuery,
    ) -> Result<RouteTraceResponse, DaemonError>;
    /// Read balancer configuration and health for the active session.
    ///
    /// # Errors
    /// Returns an API error if this backend does not expose balancer health.
    fn balancer_status(&self) -> Result<BalancerStatusResponse, DaemonError> {
        Err(DaemonError::new(
            "ENOTSUP",
            "balancer health is unavailable in this backend",
            None,
            4,
        ))
    }
    /// Query the active DNS pipeline.
    ///
    /// # Errors
    ///
    /// Returns an API error when no runtime is active or the record type is invalid.
    fn dns_query(&self, request: DnsQueryRequest) -> Result<DnsQueryResponse, DaemonError>;
    /// Active DNS state.
    ///
    /// # Errors
    ///
    /// Returns an API error when state cannot be read.
    fn dns_status(&self) -> Result<DnsStatusResponse, DaemonError>;
    /// Flush DNS cache entries.
    ///
    /// # Errors
    ///
    /// Returns an API error when flushing fails.
    fn dns_flush(&self) -> Result<DnsFlushResponse, DaemonError>;
    /// Probe the public encrypted DNS resolvers through the active outbound.
    ///
    /// Defaults to `ENOTSUP` for backends that cannot dial through an active tunnel.
    ///
    /// # Errors
    ///
    /// Returns an API error when no profile is active or probing cannot start.
    fn dns_probe(&self, request: DnsProbeRequest) -> Result<DnsProbeResponse, DaemonError> {
        let _ = request;
        Err(DaemonError::new(
            "ENOTSUP",
            "public encrypted DNS probing is not available in this backend",
            None,
            4,
        ))
    }
    /// Update persisted remote/local DNS preferences.
    ///
    /// Defaults to `ENOTSUP` for backends that do not persist DNS settings.
    ///
    /// # Errors
    ///
    /// Returns an API error when a preset is unknown or unavailable for the active outbound.
    fn set_dns_preferences(
        &self,
        request: DnsPreferencesRequest,
    ) -> Result<DnsStatusResponse, DaemonError> {
        let _ = request;
        Err(DaemonError::new(
            "ENOTSUP",
            "DNS preferences are not available in this backend",
            None,
            4,
        ))
    }
    /// Run configured probes.
    ///
    /// # Errors
    ///
    /// Returns an API error when probing cannot start.
    fn probe(&self, request: ProbeRequest) -> Result<ProbeResponse, DaemonError>;
    /// Test reachability of one outbound server endpoint with a timed TCP connection.
    ///
    /// Defaults to `ENOTSUP` for backends that cannot dial arbitrary endpoints.
    ///
    /// # Errors
    ///
    /// Returns an API error when the server, port or timeout is invalid.
    fn test_outbound(
        &self,
        request: OutboundTestRequest,
    ) -> Result<OutboundTestResponse, DaemonError> {
        let _ = request;
        Err(DaemonError::new(
            "ENOTSUP",
            "outbound reachability tests are not available in this backend",
            None,
            4,
        ))
    }
    /// Return logs starting at `since` (index offset).
    ///
    /// # Errors
    ///
    /// Returns an API error when logs cannot be read.
    fn logs(&self, follow: bool, since: Option<usize>) -> Result<Vec<LogEntry>, DaemonError>;
    /// Return routing/connection log entries starting at `since` (index offset).
    ///
    /// # Errors
    ///
    /// Returns an API error when routing logs cannot be read.
    fn routing_logs(&self, since: Option<usize>) -> Result<Vec<RoutingLogEntry>, DaemonError> {
        let _ = since;
        Ok(Vec::new())
    }
    /// Return state-change events.
    ///
    /// # Errors
    ///
    /// Returns an API error when events cannot be read.
    fn events(&self) -> Result<Vec<EventEntry>, DaemonError>;
    /// Clear retained daemon logs.
    ///
    /// # Errors
    ///
    /// Returns an API error when the cleared state cannot be persisted.
    fn clear_logs(&self) -> Result<LogClearResponse, DaemonError> {
        Ok(LogClearResponse { entries_cleared: 0 })
    }
    /// Clear retained routing and connection logs.
    ///
    /// # Errors
    ///
    /// Returns an API error when the cleared state cannot be persisted.
    fn clear_routing_logs(&self) -> Result<LogClearResponse, DaemonError> {
        Ok(LogClearResponse { entries_cleared: 0 })
    }
    /// Clear retained state-change events.
    ///
    /// # Errors
    ///
    /// Returns an API error when the cleared state cannot be persisted.
    fn clear_events(&self) -> Result<LogClearResponse, DaemonError> {
        Ok(LogClearResponse { entries_cleared: 0 })
    }
    /// Return retained per-flow tracing spans sorted by flow id.
    ///
    /// # Errors
    ///
    /// Returns an API error when spans cannot be read.
    fn spans(&self) -> Result<Vec<FlowSpan>, DaemonError> {
        Ok(Vec::new())
    }
}

/// Whether a peer uid may use the control socket.
///
/// # Errors
///
/// Returns `EPRIV` when the peer is not the daemon owner.
pub fn authorize_peer(peer_uid: u32, owner_uid: u32) -> Result<(), DaemonError> {
    if peer_uid == owner_uid {
        Ok(())
    } else {
        Err(DaemonError::new(
            "EPRIV",
            format!("peer uid {peer_uid} is not the daemon owner ({owner_uid})"),
            Some("run the client as the same user that started ordonnanzd"),
            EXIT_NOPERM,
        ))
    }
}

#[cfg(unix)]
fn owner_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn owner_uid() -> u32 {
    0
}

/// Whether a daemon control endpoint currently accepts a local connection.
pub fn control_endpoint_available(endpoint: &Path) -> bool {
    ControlStream::connect(endpoint).is_ok()
}

/// Why serving the control socket failed.
#[derive(Debug, thiserror::Error)]
pub enum DaemonServerError {
    /// Another daemon already answers on the socket.
    #[error("another daemon is already listening on {0}")]
    AlreadyRunning(PathBuf),
    /// Filesystem or socket I/O failed.
    #[error("control socket: {0}")]
    Io(#[from] io::Error),
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .ok()
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok());
                if let Some(byte) = hex {
                    out.push(byte);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            map.insert(percent_decode(key), percent_decode(value));
        }
    }
    map
}

fn profile_subpath(path: &str, suffix: &str) -> Result<String, DaemonError> {
    collection_subpath(path, "/v1/profiles/", suffix)
}

fn collection_subpath(path: &str, prefix: &str, suffix: &str) -> Result<String, DaemonError> {
    let middle = path
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .unwrap_or_default();
    if middle.is_empty() || middle.contains('/') || middle.contains('\\') {
        return Err(DaemonError::invalid("name must be one path segment"));
    }
    let name = percent_decode(middle);
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return Err(DaemonError::invalid("name must be one path segment"));
    }
    Ok(name)
}

fn test_id_subpath(path: &str, suffix: &str) -> Result<u64, DaemonError> {
    let segment = collection_subpath(path, "/v1/tests/", suffix)?;
    segment
        .parse::<u64>()
        .map_err(|_| DaemonError::invalid("test id must be an unsigned integer"))
}

fn route_query(params: &HashMap<String, String>) -> Result<RouteResolveQuery, DaemonError> {
    let target = params
        .get("target")
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| DaemonError::invalid("query parameter `target` is required"))?;
    let network = params
        .get("network")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    if !matches!(network.as_str(), "tcp" | "udp") {
        return Err(DaemonError::invalid("`network` must be tcp or udp"));
    }
    let port = params.get("port").map_or(Ok(443_u16), |value| {
        value
            .parse::<u16>()
            .map_err(|_| DaemonError::invalid("`port` must be a u16"))
    })?;
    Ok(RouteResolveQuery {
        target,
        network,
        port,
    })
}

fn parse_json_body<T: DeserializeOwned>(body: &[u8], allow_empty: bool) -> Result<T, DaemonError> {
    if body.is_empty() && allow_empty {
        return serde_json::from_slice(b"{}")
            .map_err(|error| DaemonError::invalid(format!("invalid JSON body: {error}")));
    }
    serde_json::from_slice(body)
        .map_err(|error| DaemonError::invalid(format!("invalid JSON body: {error}")))
}

struct HttpRequest {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut ControlStream) -> Result<HttpRequest, DaemonError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 1024];
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > 16 * 1024 {
            return Err(DaemonError::new(
                "E2BIG",
                "request headers exceed 16 KiB",
                None,
                64,
            ));
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| DaemonError::new("EIO", error.to_string(), None, 1))?;
        if read == 0 {
            return Err(DaemonError::new(
                "EINVAL",
                "connection closed before the request headers",
                None,
                64,
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| DaemonError::invalid("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| DaemonError::invalid("missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| DaemonError::invalid("missing HTTP target"))?
        .to_string();
    if parts
        .next()
        .is_none_or(|version| !version.starts_with("HTTP/1."))
    {
        return Err(DaemonError::invalid("only HTTP/1.x is supported"));
    }
    let mut content_length = 0_usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = value
                .trim()
                .parse::<usize>()
                .map_err(|_| DaemonError::invalid("invalid Content-Length"))?;
        }
    }
    if content_length > MAX_REQUEST_BYTES {
        return Err(DaemonError::new(
            "E2BIG",
            format!("request body exceeds {MAX_REQUEST_BYTES} bytes"),
            None,
            64,
        ));
    }
    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    while body.len() < content_length {
        let read = stream
            .read(&mut chunk)
            .map_err(|error| DaemonError::new("EIO", error.to_string(), None, 1))?;
        if read == 0 {
            return Err(DaemonError::invalid("request body is truncated"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(HttpRequest {
        method,
        target,
        body,
    })
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: String,
}

impl Reply {
    fn json<T: Serialize>(status: u16, value: &T) -> Result<Self, DaemonError> {
        let body = serde_json::to_string(value)
            .map_err(|error| DaemonError::new("EIO", error.to_string(), None, 1))?;
        Ok(Self {
            status,
            content_type: "application/json",
            body,
        })
    }

    fn ndjson<T: Serialize>(entries: &[T]) -> Result<Self, DaemonError> {
        let mut body = String::new();
        for entry in entries {
            let line = serde_json::to_string(entry)
                .map_err(|error| DaemonError::new("EIO", error.to_string(), None, 1))?;
            body.push_str(&line);
            body.push('\n');
        }
        Ok(Self {
            status: 200,
            content_type: "application/x-ndjson",
            body,
        })
    }

    fn error(error: DaemonError) -> Self {
        let body = serde_json::to_string(&ErrorEnvelope {
            error: error.clone(),
        })
        .unwrap_or_else(|_| {
            "{\"error\":{\"code\":\"EIO\",\"message\":\"encoding failed\",\"exit\":1}}".to_string()
        });
        Self {
            status: error.status_code(),
            content_type: "application/json",
            body,
        }
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    }
}

fn write_reply(stream: &mut ControlStream, reply: &Reply) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.status,
        status_text(reply.status),
        reply.content_type,
        reply.body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(reply.body.as_bytes())?;
    stream.flush()
}

fn dispatch(backend: &Arc<dyn DaemonBackend>, request: &HttpRequest) -> Result<Reply, DaemonError> {
    let (path, query) = request
        .target
        .split_once('?')
        .map_or((request.target.as_str(), None), |(path, query)| {
            (path, Some(query))
        });
    let params = query_map(query);
    match (request.method.as_str(), path) {
        ("GET", "/v1/status") => Reply::json(200, &backend.status()?),
        ("GET", "/v1/recovery") => Reply::json(200, &backend.recovery_status()?),
        ("POST", "/v1/recovery/preflight") => {
            let body: crate::recovery::RecoveryPreflightRequest =
                parse_json_body(&request.body, true)?;
            Reply::json(200, &backend.recovery_preflight(body)?)
        }
        ("POST", "/v1/recovery/diagnose") => {
            let body: crate::recovery::RecoveryPreflightRequest =
                parse_json_body(&request.body, true)?;
            Reply::json(200, &backend.recovery_diagnose(body)?)
        }
        ("POST", "/v1/recovery/confirm") => {
            let body: crate::recovery::RecoveryConfirmRequest =
                parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.recovery_confirm(body)?)
        }
        ("POST", "/v1/live-update") => {
            let body: LiveUpdateRequest = parse_json_body(&request.body, false)?;
            if !body.valid() || !backend.live_update(&body) {
                return Err(DaemonError::invalid(
                    "Live update refused. Check the active TUN and update transaction.",
                ));
            }
            Reply::json(200, &true)
        }
        ("POST", "/v1/up") => {
            if backend.ne_session_mode() {
                return Err(DaemonError::new(
                    "ENOTSUP",
                    "Network Extension mode activates tunnels through the provider Start handshake",
                    Some(
                        "start the desktop host with ORDONNANZ_NE_SOCKET or run serve without --ne-socket for system-proxy mode",
                    ),
                    4,
                ));
            }
            let body: UpRequest = parse_json_body(&request.body, true)?;
            Reply::json(200, &backend.up(body)?)
        }
        ("POST", "/v1/down") => {
            let body: DownRequest = parse_json_body(&request.body, true)?;
            Reply::json(200, &backend.down(body)?)
        }
        ("POST", "/v1/ne/attach") => Reply::json(200, &Arc::clone(backend).ne_attach()?),
        ("POST", "/v1/apply") => {
            let body: ApplyRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.apply(body)?)
        }
        ("GET", "/v1/profiles") => Reply::json(200, &backend.profiles()?),
        ("GET", "/v1/profiles/groups") => Reply::json(200, &backend.profile_groups()?),
        ("POST", "/v1/profiles/groups") => {
            let body: ProfileGroupRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.create_profile_group(body)?)
        }
        ("POST", "/v1/profiles/import") => {
            let body: ImportRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.import_profile(body)?)
        }
        ("POST", "/v1/profiles/preview-link") => {
            let body: CheckRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.preview_profile_link(body)?)
        }
        ("DELETE", path) if path.starts_with("/v1/profiles/") => {
            let name = profile_subpath(path, "")?;
            backend.delete_profile(&name)?;
            Reply::json(200, &serde_json::json!({ "deleted": true }))
        }
        ("POST", "/v1/profiles/check") => {
            let body: CheckRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.check_profile_source(body)?)
        }
        ("POST", "/v1/profiles/format") => {
            let body: FormatProfileRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.format_profile_source(body)?)
        }
        ("PUT", path) if path.starts_with("/v1/profiles/") => {
            let name = profile_subpath(path, "")?;
            let body: UpdateProfileRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.update_profile(&name, body)?)
        }
        ("POST", path) if path.starts_with("/v1/profiles/") && path.ends_with("/group") => {
            let name = profile_subpath(path, "/group")?;
            let body: ProfileGroupRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.assign_profile_group(&name, body)?)
        }
        ("GET", path) if path.starts_with("/v1/profiles/") && path.ends_with("/export") => {
            let name = profile_subpath(path, "/export")?;
            let format = params
                .get("format")
                .cloned()
                .unwrap_or_else(|| "link".to_string());
            Reply::json(200, &backend.export_profile(&name, &format)?)
        }
        ("GET", "/v1/subscriptions") => Reply::json(200, &backend.subscriptions()?),
        ("POST", "/v1/subscriptions") => {
            let body: CreateSubscriptionRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.create_subscription(body)?)
        }
        ("POST", path) if path.starts_with("/v1/subscriptions/") && path.ends_with("/update") => {
            let name = collection_subpath(path, "/v1/subscriptions/", "/update")?;
            Reply::json(200, &backend.update_subscription_now(&name)?)
        }
        ("POST", path) if path.starts_with("/v1/subscriptions/") && path.ends_with("/cancel") => {
            let name = collection_subpath(path, "/v1/subscriptions/", "/cancel")?;
            Reply::json(200, &backend.cancel_subscription_update(&name)?)
        }
        ("PUT", path) if path.starts_with("/v1/subscriptions/") => {
            let name = collection_subpath(path, "/v1/subscriptions/", "")?;
            let body: UpdateSubscriptionRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.update_subscription(&name, body)?)
        }
        ("POST", path) if path.starts_with("/v1/subscriptions/") && path.ends_with("/reveal") => {
            let name = collection_subpath(path, "/v1/subscriptions/", "/reveal")?;
            Reply::json(200, &backend.reveal_subscription_url(&name)?)
        }
        ("DELETE", path) if path.starts_with("/v1/subscriptions/") => {
            let name = collection_subpath(path, "/v1/subscriptions/", "")?;
            Reply::json(200, &backend.delete_subscription(&name)?)
        }
        ("GET", "/v1/settings") => Reply::json(200, &backend.settings()?),
        ("PUT", "/v1/settings") => {
            let body: SettingsDocument = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.update_settings(body)?)
        }
        ("PUT", "/v1/settings/security/tip") => {
            let body: SecurityTipUpdate = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.update_security_tip(body)?)
        }
        ("POST", "/v1/settings/reset") => Reply::json(200, &backend.reset_settings()?),
        ("GET", "/v1/settings/backup") => Reply::json(200, &backend.backup_settings(false)?),
        ("POST", "/v1/settings/backup") => {
            let body: SettingsBackupRequest = parse_json_body(&request.body, false)?;
            let plain = backend.backup_settings(body.include_secrets)?;
            let document = crate::backup_crypto::export_backup(
                plain,
                &body.sections,
                body.passphrase.as_deref(),
            )?;
            Reply::json(200, &document)
        }
        ("POST", "/v1/settings/restore") => {
            let value: serde_json::Value = parse_json_body(&request.body, false)?;
            let (document, passphrase) = if value.get("backup").is_some() {
                let restore: SettingsRestoreRequest =
                    serde_json::from_value(value).map_err(|error| {
                        DaemonError::invalid(format!("invalid restore request: {error}"))
                    })?;
                (restore.backup, restore.passphrase)
            } else {
                let document: SettingsBackupDocument =
                    serde_json::from_value(value).map_err(|error| {
                        DaemonError::invalid(format!("invalid settings backup: {error}"))
                    })?;
                (document, None)
            };
            let plain =
                crate::backup_crypto::resolve_backup_document(document, passphrase.as_deref())?;
            Reply::json(200, &backend.restore_settings(plain)?)
        }
        ("GET", "/v1/settings/capabilities") => Reply::json(200, &backend.settings_capabilities()?),
        ("GET", "/v1/traffic") => Reply::json(200, &backend.traffic()?),
        ("GET", "/v1/traffic/usage") => Reply::json(200, &backend.traffic_usage()?),
        ("GET", "/v1/gaming") => Reply::json(200, &backend.gaming(None)?),
        ("PUT", "/v1/gaming") => Reply::json(
            200,
            &backend.gaming(Some(parse_json_body(&request.body, false)?))?,
        ),
        ("GET", "/v1/connections") => Reply::json(200, &backend.connections()?),
        ("GET", "/v1/proxy") => Reply::json(200, &backend.proxy_status()?),
        ("GET", "/v1/network/map") => Reply::json(200, &backend.network_map()?),
        ("POST", "/v1/network/orphans/cleanup") => {
            let body = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.cleanup_orphans(body)?)
        }
        ("GET", "/v1/routes/balancers") => Reply::json(200, &backend.balancer_status()?),
        ("GET", "/v1/import/sources") => Reply::json(200, &backend.import_sources()?),
        ("POST", "/v1/import/clients") => {
            let body: ImportFromClientRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.import_from_client(body)?)
        }
        ("GET", "/v1/system/monitoring") => Reply::json(200, &backend.system_monitoring()?),
        ("GET", "/v1/routing/config") => Reply::json(200, &backend.routing_config()?),
        ("GET", "/v1/routing/bypass/catalog") => Reply::json(200, &backend.bypass_catalog()?),
        ("POST", "/v1/routing/bypass") => {
            let body: BypassResolveRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.resolve_bypass(body)?)
        }
        ("POST", "/v1/routing/bypass/jobs") => {
            let body: BypassResolveRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.start_bypass_job(body)?)
        }
        ("GET", path) if path.starts_with("/v1/routing/bypass/jobs/") => {
            let raw = path.trim_start_matches("/v1/routing/bypass/jobs/");
            let id = raw.parse::<u64>().map_err(|_| {
                DaemonError::invalid("bypass job id must be a non-negative integer")
            })?;
            Reply::json(200, &backend.bypass_job(id)?)
        }
        ("GET", "/v1/tests") => Reply::json(200, &backend.tests()?),
        ("POST", "/v1/tests") => {
            let body: TestRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.create_test(body)?)
        }
        ("GET", path) if path.starts_with("/v1/tests/") => {
            let id = test_id_subpath(path, "")?;
            Reply::json(200, &backend.test_job(id)?)
        }
        ("POST", path) if path.starts_with("/v1/tests/") && path.ends_with("/cancel") => {
            let id = test_id_subpath(path, "/cancel")?;
            Reply::json(200, &backend.cancel_test(id)?)
        }
        ("POST", "/v1/outbounds/test") => {
            let body: OutboundTestRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.test_outbound(body)?)
        }
        ("GET", "/v1/routes/resolve") => {
            Reply::json(200, &backend.resolve_route(route_query(&params)?)?)
        }
        ("GET", "/v1/routes/trace") => {
            Reply::json(200, &backend.resolve_route_trace(route_query(&params)?)?)
        }
        ("GET", "/v1/dns") => Reply::json(200, &backend.dns_status()?),
        ("POST", "/v1/dns/query") => {
            let body: DnsQueryRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.dns_query(body)?)
        }
        ("POST", "/v1/dns/flush") => Reply::json(200, &backend.dns_flush()?),
        ("POST", "/v1/dns/probe") => {
            let body: DnsProbeRequest = parse_json_body(&request.body, true)?;
            Reply::json(200, &backend.dns_probe(body)?)
        }
        ("POST", "/v1/dns/preferences") => {
            let body: DnsPreferencesRequest = parse_json_body(&request.body, false)?;
            Reply::json(200, &backend.set_dns_preferences(body)?)
        }
        ("POST", "/v1/probe") => {
            let body: ProbeRequest = parse_json_body(&request.body, true)?;
            Reply::json(200, &backend.probe(body)?)
        }
        ("GET", "/v1/logs") => {
            let follow = params
                .get("follow")
                .is_some_and(|value| matches!(value.as_str(), "1" | "true"));
            let since = params
                .get("since")
                .map(|value| {
                    value
                        .parse::<usize>()
                        .map_err(|_| DaemonError::invalid("`since` must be a non-negative integer"))
                })
                .transpose()?;
            Reply::ndjson(&backend.logs(follow, since)?)
        }
        ("GET", "/v1/routing/logs") => {
            let since = params
                .get("since")
                .map(|value| {
                    value
                        .parse::<usize>()
                        .map_err(|_| DaemonError::invalid("`since` must be a non-negative integer"))
                })
                .transpose()?;
            Reply::ndjson(&backend.routing_logs(since)?)
        }
        ("POST", "/v1/logs/clear") => Reply::json(200, &backend.clear_logs()?),
        ("POST", "/v1/routing/logs/clear") => Reply::json(200, &backend.clear_routing_logs()?),
        ("GET", "/v1/events") => Reply::ndjson(&backend.events()?),
        ("POST", "/v1/events/clear") => Reply::json(200, &backend.clear_events()?),
        ("GET", "/v1/spans") => Reply::json(200, &backend.spans()?),
        _ => Err(DaemonError::not_found(format!(
            "no {} handler for {path}",
            request.method
        ))),
    }
}

fn handle_stream(mut stream: ControlStream, backend: &Arc<dyn DaemonBackend>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let reply = match read_http_request(&mut stream) {
        Ok(request) => {
            let path = request.target.split('?').next().unwrap_or_default();
            if request.method == "GET" && is_stream_path(path) {
                handle_streaming(&mut stream, backend.as_ref(), &request);
                return;
            }
            match dispatch(backend, &request) {
                Ok(reply) => reply,
                Err(error) => Reply::error(error),
            }
        }
        Err(error) => Reply::error(error),
    };
    let _ = write_reply(&mut stream, &reply);
}

fn is_stream_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/stream/status"
            | "/v1/stream/logs"
            | "/v1/stream/events"
            | "/v1/stream/traffic"
            | "/v1/stream/connections"
            | "/v1/stream/spans"
    )
}

fn stream_peer_closed(stream: &mut ControlStream) -> bool {
    stream.peer_closed()
}

fn write_stream_line<T: Serialize>(stream: &mut ControlStream, value: &T) -> bool {
    let Ok(mut line) = serde_json::to_string(value) else {
        return false;
    };
    line.push('\n');
    stream.write_all(line.as_bytes()).is_ok() && stream.flush().is_ok()
}

fn stream_param_usize(
    params: &HashMap<String, String>,
    key: &str,
) -> Result<Option<usize>, DaemonError> {
    params
        .get(key)
        .map(|value| {
            value.parse::<usize>().map_err(|_| {
                DaemonError::invalid(format!("query parameter `{key}` must be an integer"))
            })
        })
        .transpose()
}

fn handle_streaming(
    stream: &mut ControlStream,
    backend: &dyn DaemonBackend,
    request: &HttpRequest,
) {
    let (path, query) = request
        .target
        .split_once('?')
        .map_or((request.target.as_str(), None), |(path, query)| {
            (path, Some(query))
        });
    let params = query_map(query);
    let interval_ms = match params.get("interval_ms") {
        Some(value) => match value.parse::<u64>() {
            Ok(value) if (10..=60_000).contains(&value) => value,
            _ => {
                let _ = write_reply(
                    stream,
                    &Reply::error(DaemonError::invalid(
                        "`interval_ms` must be between 10 and 60000",
                    )),
                );
                return;
            }
        },
        None => 500,
    };
    let limit = match stream_param_usize(&params, "limit") {
        Ok(Some(0)) => {
            let _ = write_reply(
                stream,
                &Reply::error(DaemonError::invalid("`limit` must be a positive integer")),
            );
            return;
        }
        Ok(limit) => limit,
        Err(error) => {
            let _ = write_reply(stream, &Reply::error(error));
            return;
        }
    };
    let follow = match params.get("follow").map(String::as_str) {
        None | Some("1") | Some("true") => true,
        Some("0") | Some("false") => false,
        Some(_) => {
            let _ = write_reply(
                stream,
                &Reply::error(DaemonError::invalid("`follow` must be 0 or 1")),
            );
            return;
        }
    };
    let since = match stream_param_usize(&params, "since") {
        Ok(since) => since,
        Err(error) => {
            let _ = write_reply(stream, &Reply::error(error));
            return;
        }
    };
    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    if stream.write_all(header.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1)));
    let interval = Duration::from_millis(interval_ms);
    let mut sent = 0_usize;
    let reached_limit = |sent: usize| limit.is_some_and(|limit| sent >= limit);
    match path {
        "/v1/stream/status" => loop {
            let Ok(status) = backend.status() else {
                return;
            };
            if !write_stream_line(stream, &status) {
                return;
            }
            sent += 1;
            if reached_limit(sent) || stream_peer_closed(stream) {
                return;
            }
            std::thread::sleep(interval);
        },
        "/v1/stream/traffic" => {
            let mut previous: Option<(Instant, TrafficSnapshot)> = None;
            loop {
                let Ok(snapshot) = backend.traffic() else {
                    return;
                };
                let now = Instant::now();
                let (up_bps, down_bps) = match &previous {
                    Some((then, before)) if now > *then => {
                        let elapsed = now.duration_since(*then).as_secs_f64();
                        let up = snapshot.bytes_up.saturating_sub(before.bytes_up) as f64 / elapsed;
                        let down =
                            snapshot.bytes_down.saturating_sub(before.bytes_down) as f64 / elapsed;
                        (up as u64, down as u64)
                    }
                    _ => (0, 0),
                };
                let sample = TrafficSample {
                    at: snapshot.at,
                    bytes_up: snapshot.bytes_up,
                    bytes_down: snapshot.bytes_down,
                    up_bps,
                    down_bps,
                    active_connections: snapshot.active_connections,
                };
                previous = Some((now, snapshot));
                if !write_stream_line(stream, &sample) {
                    return;
                }
                sent += 1;
                if reached_limit(sent) || stream_peer_closed(stream) {
                    return;
                }
                std::thread::sleep(interval);
            }
        }
        "/v1/stream/connections" => loop {
            let Ok(connections) = backend.connections() else {
                return;
            };
            if !write_stream_line(stream, &connections) {
                return;
            }
            sent += 1;
            if reached_limit(sent) || stream_peer_closed(stream) {
                return;
            }
            std::thread::sleep(interval);
        },
        "/v1/stream/spans" => loop {
            let Ok(spans) = backend.spans() else {
                return;
            };
            if !write_stream_line(stream, &spans) {
                return;
            }
            sent += 1;
            if reached_limit(sent) || stream_peer_closed(stream) {
                return;
            }
            std::thread::sleep(interval);
        },
        "/v1/stream/logs" => {
            let mut cursor = since.unwrap_or(0);
            loop {
                let Ok(entries) = backend.logs(follow, Some(cursor)) else {
                    return;
                };
                cursor += entries.len();
                for entry in entries {
                    if !write_stream_line(stream, &entry) {
                        return;
                    }
                    sent += 1;
                    if reached_limit(sent) {
                        return;
                    }
                }
                if !follow || stream_peer_closed(stream) {
                    return;
                }
                std::thread::sleep(interval);
            }
        }
        "/v1/stream/events" => {
            let mut cursor = since.unwrap_or(0);
            loop {
                let Ok(entries) = backend.events() else {
                    return;
                };
                let len = entries.len();
                if cursor < len {
                    for entry in entries.iter().skip(cursor) {
                        if !write_stream_line(stream, entry) {
                            return;
                        }
                        sent += 1;
                        if reached_limit(sent) {
                            return;
                        }
                    }
                }
                cursor = len;
                if !follow || stream_peer_closed(stream) {
                    return;
                }
                std::thread::sleep(interval);
            }
        }
        _ => (),
    }
}

/// Bind, secure and serve the control endpoint forever.
///
/// Unix sockets are created with mode `0600` and every accepted connection is checked
/// against the daemon's effective uid with kernel peer credentials before any request is
/// parsed. Windows named pipes carry an owner-only DACL and the transport verifies the
/// client user SID before invoking the handler.
///
/// # Errors
///
/// Returns [`DaemonServerError`] if another daemon owns the endpoint or binding/serving
/// fails.
pub fn serve_control_socket(
    path: &Path,
    backend: Arc<dyn DaemonBackend>,
) -> Result<(), DaemonServerError> {
    let owner = owner_uid();
    crate::transport::serve(path, move |stream| {
        let authorized = stream
            .peer_uid()
            .map(|peer| authorize_peer(peer, owner))
            .unwrap_or_else(|| {
                Err(DaemonError::new(
                    "EPRIV",
                    "cannot determine the peer user id",
                    None,
                    EXIT_NOPERM,
                ))
            });
        let backend = Arc::clone(&backend);
        std::thread::spawn(move || {
            let mut stream = stream;
            if let Err(error) = authorized {
                let _ = write_reply(&mut stream, &Reply::error(error));
                return;
            }
            handle_stream(stream, &backend);
        });
    })
}

/// Why a client request failed.
#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    /// The socket could not be reached or I/O failed.
    #[error("daemon unavailable: {0}")]
    Unavailable(String),
    /// The daemon answered with the error envelope.
    #[error("{0}")]
    Api(DaemonError),
    /// The response was not valid HTTP or JSON.
    #[error("invalid daemon response: {0}")]
    Protocol(String),
}

impl DaemonClientError {
    /// Exit status the CLI should return.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Unavailable(_) => EXIT_UNAVAILABLE,
            Self::Api(error) => error.exit,
            Self::Protocol(_) => 1,
        }
    }
}

/// Blocking local HTTP client for the daemon control API (Unix socket or Windows pipe).
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket: PathBuf,
}

impl DaemonClient {
    /// A client for the control endpoint at `socket`.
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The control endpoint path or pipe name.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Send one request and return `(status, content_type, body)`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] for I/O, framing or error-envelope responses.
    pub fn request_raw(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, String, String), DaemonClientError> {
        let mut stream = ControlStream::connect(&self.socket).map_err(|error| {
            DaemonClientError::Unavailable(format!("{}: {error}", self.socket.display()))
        })?;
        let body = body.unwrap_or(&[]);
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|error| DaemonClientError::Unavailable(error.to_string()))?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| DaemonClientError::Unavailable(error.to_string()))?;
        let text = String::from_utf8_lossy(&response).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| {
            DaemonClientError::Protocol("missing HTTP header terminator".to_string())
        })?;
        let mut lines = head.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| DaemonClientError::Protocol("missing HTTP status line".to_string()))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| {
                DaemonClientError::Protocol(format!("bad status line `{status_line}`"))
            })?;
        let content_type = lines
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-type")
                    .then(|| value.trim().to_string())
            })
            .unwrap_or_default();
        if status >= 400 {
            let envelope: ErrorEnvelope = serde_json::from_str(body)
                .map_err(|_| DaemonClientError::Protocol(format!("HTTP {status}: {body}")))?;
            return Err(DaemonClientError::Api(envelope.error));
        }
        Ok((status, content_type, body.to_string()))
    }

    fn request_json<T: DeserializeOwned>(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<T, DaemonClientError> {
        let (_, _, body) = self.request_raw(method, target, body)?;
        serde_json::from_str(&body)
            .map_err(|error| DaemonClientError::Protocol(format!("invalid JSON: {error}")))
    }

    fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        target: &str,
        body: &B,
    ) -> Result<T, DaemonClientError> {
        let bytes = serde_json::to_vec(body)
            .map_err(|error| DaemonClientError::Protocol(error.to_string()))?;
        self.request_json("POST", target, Some(&bytes))
    }

    /// `GET /v1/status`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn status(&self) -> Result<StatusResponse, DaemonClientError> {
        self.request_json("GET", "/v1/status", None)
    }

    /// Request an installer handoff on the existing authenticated control endpoint.
    ///
    /// # Errors
    /// Returns an error when the session cannot make this transition.
    pub fn live_update(&self, request: &LiveUpdateRequest) -> Result<bool, DaemonClientError> {
        self.post_json("/v1/live-update", request)
    }

    /// `POST /v1/up`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn up(&self, request: &UpRequest) -> Result<StatusResponse, DaemonClientError> {
        self.post_json("/v1/up", request)
    }

    /// `POST /v1/down`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn down(&self, request: &DownRequest) -> Result<StatusResponse, DaemonClientError> {
        self.post_json("/v1/down", request)
    }

    /// `POST /v1/ne/attach`: connect the daemon to the signed macOS provider XPC endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn ne_attach(&self) -> Result<StatusResponse, DaemonClientError> {
        self.request_json("POST", "/v1/ne/attach", Some(b"{}"))
    }

    /// `GET /v1/recovery`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn recovery_status(
        &self,
    ) -> Result<crate::recovery::RecoveryStatusResponse, DaemonClientError> {
        self.request_json("GET", "/v1/recovery", None)
    }

    /// `POST /v1/recovery/preflight`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn recovery_preflight(
        &self,
        request: &crate::recovery::RecoveryPreflightRequest,
    ) -> Result<crate::recovery::PreflightReport, DaemonClientError> {
        self.post_json("/v1/recovery/preflight", request)
    }

    /// `POST /v1/recovery/diagnose`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn recovery_diagnose(
        &self,
        request: &crate::recovery::RecoveryPreflightRequest,
    ) -> Result<crate::recovery::PreflightReport, DaemonClientError> {
        self.post_json("/v1/recovery/diagnose", request)
    }

    /// `POST /v1/recovery/confirm`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn recovery_confirm(
        &self,
        request: &crate::recovery::RecoveryConfirmRequest,
    ) -> Result<crate::recovery::RecoveryReport, DaemonClientError> {
        self.post_json("/v1/recovery/confirm", request)
    }

    /// `POST /v1/apply`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn apply(&self, request: &ApplyRequest) -> Result<ApplyResponse, DaemonClientError> {
        self.post_json("/v1/apply", request)
    }

    /// `GET /v1/profiles`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn profiles(&self) -> Result<Vec<ProfileView>, DaemonClientError> {
        self.request_json("GET", "/v1/profiles", None)
    }

    /// `GET /v1/profiles/groups`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn profile_groups(&self) -> Result<ProfileGroupsResponse, DaemonClientError> {
        self.request_json("GET", "/v1/profiles/groups", None)
    }

    /// `POST /v1/profiles/groups`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn create_profile_group(
        &self,
        request: &ProfileGroupRequest,
    ) -> Result<ProfileGroupsResponse, DaemonClientError> {
        self.post_json("/v1/profiles/groups", request)
    }

    /// `POST /v1/profiles/{name}/group`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn assign_profile_group(
        &self,
        profile: &str,
        request: &ProfileGroupRequest,
    ) -> Result<ProfileView, DaemonClientError> {
        let encoded = encode_path_segment(profile);
        self.post_json(&format!("/v1/profiles/{encoded}/group"), request)
    }

    /// `POST /v1/profiles/import`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn import_profile(
        &self,
        request: &ImportRequest,
    ) -> Result<ImportResponse, DaemonClientError> {
        self.post_json("/v1/profiles/import", request)
    }

    /// Preview a share link without writing a profile.
    ///
    /// # Errors
    ///
    /// Returns a transport, validation or backend error.
    pub fn preview_profile_link(
        &self,
        request: &CheckRequest,
    ) -> Result<ProfileLinkPreview, DaemonClientError> {
        self.post_json("/v1/profiles/preview-link", request)
    }

    /// Delete an inactive local profile.
    ///
    /// # Errors
    ///
    /// Returns a transport or backend error if deletion fails.
    pub fn delete_profile(&self, name: &str) -> Result<(), DaemonClientError> {
        let path = format!("/v1/profiles/{}", encode_path_segment(name));
        self.request_json::<serde_json::Value>("DELETE", &path, None)
            .map(|_| ())
    }

    /// `POST /v1/profiles/check`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn check_profile_source(
        &self,
        request: &CheckRequest,
    ) -> Result<CheckResponse, DaemonClientError> {
        self.post_json("/v1/profiles/check", request)
    }

    /// `PUT /v1/profiles/{name}`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn update_profile(
        &self,
        name: &str,
        request: &UpdateProfileRequest,
    ) -> Result<ImportResponse, DaemonClientError> {
        let encoded = encode_path_segment(name);
        let bytes = serde_json::to_vec(request)
            .map_err(|error| DaemonClientError::Protocol(error.to_string()))?;
        self.request_json("PUT", &format!("/v1/profiles/{encoded}"), Some(&bytes))
    }

    /// `POST /v1/profiles/format`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn format_profile_source(
        &self,
        request: &FormatProfileRequest,
    ) -> Result<FormatProfileResponse, DaemonClientError> {
        self.post_json("/v1/profiles/format", request)
    }

    /// `GET /v1/profiles/{name}/export`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn export_profile(
        &self,
        name: &str,
        format: &str,
    ) -> Result<ExportResponse, DaemonClientError> {
        let encoded = encode_path_segment(name);
        let format = encode_path_segment(format);
        self.request_json(
            "GET",
            &format!("/v1/profiles/{encoded}/export?format={format}"),
            None,
        )
    }

    /// `GET /v1/subscriptions`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn subscriptions(&self) -> Result<SubscriptionListResponse, DaemonClientError> {
        self.request_json("GET", "/v1/subscriptions", None)
    }

    /// `POST /v1/subscriptions`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn create_subscription(
        &self,
        request: &CreateSubscriptionRequest,
    ) -> Result<SubscriptionView, DaemonClientError> {
        self.post_json("/v1/subscriptions", request)
    }

    /// `PUT /v1/subscriptions/{name}`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn update_subscription(
        &self,
        name: &str,
        request: &UpdateSubscriptionRequest,
    ) -> Result<SubscriptionView, DaemonClientError> {
        let encoded = encode_path_segment(name);
        let bytes = serde_json::to_vec(request)
            .map_err(|error| DaemonClientError::Protocol(error.to_string()))?;
        self.request_json("PUT", &format!("/v1/subscriptions/{encoded}"), Some(&bytes))
    }

    /// `DELETE /v1/subscriptions/{name}`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn delete_subscription(
        &self,
        name: &str,
    ) -> Result<SubscriptionListResponse, DaemonClientError> {
        let encoded = encode_path_segment(name);
        self.request_json("DELETE", &format!("/v1/subscriptions/{encoded}"), None)
    }

    /// `POST /v1/subscriptions/{name}/reveal`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn reveal_subscription_url(
        &self,
        name: &str,
    ) -> Result<SubscriptionUrlRevealResponse, DaemonClientError> {
        let encoded = encode_path_segment(name);
        self.request_json(
            "POST",
            &format!("/v1/subscriptions/{encoded}/reveal"),
            Some(b"{}"),
        )
    }

    /// `POST /v1/subscriptions/{name}/update`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn update_subscription_now(
        &self,
        name: &str,
    ) -> Result<SubscriptionUpdateResponse, DaemonClientError> {
        let encoded = encode_path_segment(name);
        self.request_json(
            "POST",
            &format!("/v1/subscriptions/{encoded}/update"),
            Some(b"{}"),
        )
    }

    /// `POST /v1/subscriptions/{name}/cancel`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn cancel_subscription_update(
        &self,
        name: &str,
    ) -> Result<SubscriptionCancelResponse, DaemonClientError> {
        let encoded = encode_path_segment(name);
        self.request_json(
            "POST",
            &format!("/v1/subscriptions/{encoded}/cancel"),
            Some(b"{}"),
        )
    }

    /// `GET /v1/settings`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn settings(&self) -> Result<SettingsResponse, DaemonClientError> {
        self.request_json("GET", "/v1/settings", None)
    }

    /// `PUT /v1/settings`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn update_settings(
        &self,
        settings: &SettingsDocument,
    ) -> Result<SettingsResponse, DaemonClientError> {
        self.request_json(
            "PUT",
            "/v1/settings",
            Some(
                &serde_json::to_vec(settings)
                    .map_err(|error| DaemonClientError::Protocol(error.to_string()))?,
            ),
        )
    }

    /// Persist the visibility of one security tip.
    ///
    /// # Errors
    /// Returns a transport or API error.
    pub fn update_security_tip(
        &self,
        update: &SecurityTipUpdate,
    ) -> Result<SettingsResponse, DaemonClientError> {
        let bytes = serde_json::to_vec(update)
            .map_err(|error| DaemonClientError::Protocol(error.to_string()))?;
        self.request_json("PUT", "/v1/settings/security/tip", Some(&bytes))
    }

    /// `POST /v1/settings/reset`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn reset_settings(&self) -> Result<SettingsResponse, DaemonClientError> {
        self.request_json("POST", "/v1/settings/reset", Some(b"{}"))
    }

    /// `GET /v1/settings/backup`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn backup_settings(&self) -> Result<SettingsBackup, DaemonClientError> {
        self.request_json("GET", "/v1/settings/backup", None)
    }

    /// `POST /v1/settings/restore`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn restore_settings(
        &self,
        backup: &SettingsBackup,
    ) -> Result<SettingsResponse, DaemonClientError> {
        self.request_json(
            "POST",
            "/v1/settings/restore",
            Some(
                &serde_json::to_vec(backup)
                    .map_err(|error| DaemonClientError::Protocol(error.to_string()))?,
            ),
        )
    }

    /// `POST /v1/settings/backup`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn export_settings_backup(
        &self,
        request: &SettingsBackupRequest,
    ) -> Result<SettingsBackupDocument, DaemonClientError> {
        self.request_json(
            "POST",
            "/v1/settings/backup",
            Some(
                &serde_json::to_vec(request)
                    .map_err(|error| DaemonClientError::Protocol(error.to_string()))?,
            ),
        )
    }

    /// `POST /v1/settings/restore` with a plain or encrypted backup document.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn restore_settings_document(
        &self,
        request: &SettingsRestoreRequest,
    ) -> Result<SettingsResponse, DaemonClientError> {
        self.request_json(
            "POST",
            "/v1/settings/restore",
            Some(
                &serde_json::to_vec(request)
                    .map_err(|error| DaemonClientError::Protocol(error.to_string()))?,
            ),
        )
    }

    /// `GET /v1/system/monitoring`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn system_monitoring(&self) -> Result<SystemMonitoringResponse, DaemonClientError> {
        self.request_json("GET", "/v1/system/monitoring", None)
    }

    /// `GET /v1/routing/config`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn routing_config(&self) -> Result<RoutingConfigResponse, DaemonClientError> {
        self.request_json("GET", "/v1/routing/config", None)
    }

    /// `GET /v1/settings/capabilities`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn settings_capabilities(&self) -> Result<SettingsCapabilitiesResponse, DaemonClientError> {
        self.request_json("GET", "/v1/settings/capabilities", None)
    }

    /// `GET /v1/traffic`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn traffic(&self) -> Result<TrafficSnapshot, DaemonClientError> {
        self.request_json("GET", "/v1/traffic", None)
    }

    /// `GET /v1/traffic/usage`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn traffic_usage(&self) -> Result<TrafficUsageResponse, DaemonClientError> {
        self.request_json("GET", "/v1/traffic/usage", None)
    }

    /// `GET /v1/connections`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn connections(&self) -> Result<ConnectionsResponse, DaemonClientError> {
        self.request_json("GET", "/v1/connections", None)
    }

    /// Open one NDJSON stream endpoint and return a line reader.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when connecting, writing or reading the response
    /// headers fails, or when the daemon answers with an error envelope.
    pub fn open_stream(&self, target: &str) -> Result<DaemonStream, DaemonClientError> {
        let mut stream = ControlStream::connect(&self.socket)
            .map_err(|error| DaemonClientError::Unavailable(error.to_string()))?;
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|error| DaemonClientError::Unavailable(error.to_string()))?;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let read = reader
            .read_line(&mut status_line)
            .map_err(|error| DaemonClientError::Protocol(format!("stream status: {error}")))?;
        if read == 0 {
            return Err(DaemonClientError::Protocol(
                "stream closed before response headers".to_string(),
            ));
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| DaemonClientError::Protocol("invalid stream status line".to_string()))?;
        let mut header = String::new();
        loop {
            header.clear();
            let read = reader
                .read_line(&mut header)
                .map_err(|error| DaemonClientError::Protocol(format!("stream header: {error}")))?;
            if read == 0 || header == "\r\n" || header == "\n" {
                break;
            }
        }
        if status != 200 {
            let mut body = String::new();
            let _ = reader.read_to_string(&mut body);
            if let Ok(envelope) = serde_json::from_str::<ErrorEnvelope>(&body) {
                return Err(DaemonClientError::Api(envelope.error));
            }
            return Err(DaemonClientError::Protocol(format!(
                "stream endpoint answered HTTP {status}"
            )));
        }
        Ok(DaemonStream { reader })
    }

    /// Open `/v1/stream/status`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the stream cannot be opened.
    pub fn stream_status(
        &self,
        interval_ms: u64,
        limit: Option<usize>,
    ) -> Result<DaemonStream, DaemonClientError> {
        let mut target = format!("/v1/stream/status?interval_ms={interval_ms}");
        if let Some(limit) = limit {
            target.push_str(&format!("&limit={limit}"));
        }
        self.open_stream(&target)
    }

    /// Open `/v1/stream/logs`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the stream cannot be opened.
    pub fn stream_logs(
        &self,
        since: Option<usize>,
        follow: bool,
        interval_ms: u64,
        limit: Option<usize>,
    ) -> Result<DaemonStream, DaemonClientError> {
        let mut target = format!(
            "/v1/stream/logs?follow={}&interval_ms={interval_ms}",
            u8::from(follow)
        );
        if let Some(since) = since {
            target.push_str(&format!("&since={since}"));
        }
        if let Some(limit) = limit {
            target.push_str(&format!("&limit={limit}"));
        }
        self.open_stream(&target)
    }

    /// Open `/v1/stream/events`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the stream cannot be opened.
    pub fn stream_events(
        &self,
        since: Option<usize>,
        follow: bool,
        interval_ms: u64,
        limit: Option<usize>,
    ) -> Result<DaemonStream, DaemonClientError> {
        let mut target = format!(
            "/v1/stream/events?follow={}&interval_ms={interval_ms}",
            u8::from(follow)
        );
        if let Some(since) = since {
            target.push_str(&format!("&since={since}"));
        }
        if let Some(limit) = limit {
            target.push_str(&format!("&limit={limit}"));
        }
        self.open_stream(&target)
    }

    /// Open `/v1/stream/traffic`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the stream cannot be opened.
    pub fn stream_traffic(
        &self,
        interval_ms: u64,
        limit: Option<usize>,
    ) -> Result<DaemonStream, DaemonClientError> {
        let mut target = format!("/v1/stream/traffic?interval_ms={interval_ms}");
        if let Some(limit) = limit {
            target.push_str(&format!("&limit={limit}"));
        }
        self.open_stream(&target)
    }

    /// Open `/v1/stream/connections`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the stream cannot be opened.
    pub fn stream_connections(
        &self,
        interval_ms: u64,
        limit: Option<usize>,
    ) -> Result<DaemonStream, DaemonClientError> {
        let mut target = format!("/v1/stream/connections?interval_ms={interval_ms}");
        if let Some(limit) = limit {
            target.push_str(&format!("&limit={limit}"));
        }
        self.open_stream(&target)
    }

    /// Open `/v1/stream/spans`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the stream cannot be opened.
    pub fn stream_spans(
        &self,
        interval_ms: u64,
        limit: Option<usize>,
    ) -> Result<DaemonStream, DaemonClientError> {
        let mut target = format!("/v1/stream/spans?interval_ms={interval_ms}");
        if let Some(limit) = limit {
            target.push_str(&format!("&limit={limit}"));
        }
        self.open_stream(&target)
    }

    /// `GET /v1/proxy`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn proxy_status(&self) -> Result<ProxyStatusResponse, DaemonClientError> {
        self.request_json("GET", "/v1/proxy", None)
    }

    /// `GET /v1/network/map`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn network_map(&self) -> Result<NetworkMapResponse, DaemonClientError> {
        self.request_json("GET", "/v1/network/map", None)
    }

    /// Read the active session's balancer policy and health.
    ///
    /// # Errors
    /// Returns a transport or API error when health cannot be read.
    pub fn balancer_status(&self) -> Result<BalancerStatusResponse, DaemonClientError> {
        self.request_json("GET", "/v1/routes/balancers", None)
    }

    /// `GET /v1/import/sources`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn import_sources(&self) -> Result<ImportSourcesResponse, DaemonClientError> {
        self.request_json("GET", "/v1/import/sources", None)
    }

    /// `POST /v1/import/clients`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn import_from_client(
        &self,
        request: &ImportFromClientRequest,
    ) -> Result<ImportFromClientResponse, DaemonClientError> {
        self.post_json("/v1/import/clients", request)
    }

    /// `GET /v1/routing/bypass/catalog`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn bypass_catalog(&self) -> Result<BypassCatalogResponse, DaemonClientError> {
        self.request_json("GET", "/v1/routing/bypass/catalog", None)
    }

    /// `POST /v1/routing/bypass`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn resolve_bypass(
        &self,
        request: &BypassResolveRequest,
    ) -> Result<BypassResolveResponse, DaemonClientError> {
        self.post_json("/v1/routing/bypass", request)
    }

    /// `POST /v1/routing/bypass/jobs`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn start_bypass_job(
        &self,
        request: &BypassResolveRequest,
    ) -> Result<BypassJobView, DaemonClientError> {
        self.post_json("/v1/routing/bypass/jobs", request)
    }

    /// `GET /v1/routing/bypass/jobs/{id}`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn bypass_job(&self, id: u64) -> Result<BypassJobView, DaemonClientError> {
        self.request_json("GET", &format!("/v1/routing/bypass/jobs/{id}"), None)
    }

    /// `GET /v1/tests`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn tests(&self) -> Result<TestListResponse, DaemonClientError> {
        self.request_json("GET", "/v1/tests", None)
    }

    /// `POST /v1/tests`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn create_test(&self, request: &TestRequest) -> Result<TestJobView, DaemonClientError> {
        self.post_json("/v1/tests", request)
    }

    /// `GET /v1/tests/{id}`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn test_job(&self, id: u64) -> Result<TestJobView, DaemonClientError> {
        self.request_json("GET", &format!("/v1/tests/{id}"), None)
    }

    /// `POST /v1/tests/{id}/cancel`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn cancel_test(&self, id: u64) -> Result<TestJobView, DaemonClientError> {
        self.request_json("POST", &format!("/v1/tests/{id}/cancel"), Some(b"{}"))
    }

    /// `GET /v1/routes/resolve`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn resolve_route(
        &self,
        target: &str,
        network: &str,
        port: u16,
    ) -> Result<RouteResolveResponse, DaemonClientError> {
        let encoded = target
            .replace('%', "%25")
            .replace('&', "%26")
            .replace('=', "%3D");
        self.request_json(
            "GET",
            &format!("/v1/routes/resolve?target={encoded}&network={network}&port={port}"),
            None,
        )
    }

    /// `GET /v1/routes/trace`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn resolve_route_trace(
        &self,
        target: &str,
        network: &str,
        port: u16,
    ) -> Result<RouteTraceResponse, DaemonClientError> {
        let encoded = target
            .replace('%', "%25")
            .replace('&', "%26")
            .replace('=', "%3D");
        self.request_json(
            "GET",
            &format!("/v1/routes/trace?target={encoded}&network={network}&port={port}"),
            None,
        )
    }

    /// `POST /v1/dns/query`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn dns_query(
        &self,
        request: &DnsQueryRequest,
    ) -> Result<DnsQueryResponse, DaemonClientError> {
        self.post_json("/v1/dns/query", request)
    }

    /// `GET /v1/dns`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn dns_status(&self) -> Result<DnsStatusResponse, DaemonClientError> {
        self.request_json("GET", "/v1/dns", None)
    }

    /// `POST /v1/dns/flush`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn dns_flush(&self) -> Result<DnsFlushResponse, DaemonClientError> {
        self.request_json("POST", "/v1/dns/flush", Some(b"{}"))
    }

    /// `POST /v1/dns/probe`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn dns_probe(
        &self,
        request: &DnsProbeRequest,
    ) -> Result<DnsProbeResponse, DaemonClientError> {
        self.post_json("/v1/dns/probe", request)
    }

    /// `POST /v1/dns/preferences`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn set_dns_preferences(
        &self,
        request: &DnsPreferencesRequest,
    ) -> Result<DnsStatusResponse, DaemonClientError> {
        self.post_json("/v1/dns/preferences", request)
    }

    /// `POST /v1/probe`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn probe(&self, request: &ProbeRequest) -> Result<ProbeResponse, DaemonClientError> {
        self.post_json("/v1/probe", request)
    }

    /// `POST /v1/outbounds/test`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn test_outbound(
        &self,
        request: &OutboundTestRequest,
    ) -> Result<OutboundTestResponse, DaemonClientError> {
        self.post_json("/v1/outbounds/test", request)
    }

    /// `GET /v1/logs` as NDJSON lines.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport, framing or API failure.
    pub fn logs(
        &self,
        follow: bool,
        since: Option<usize>,
    ) -> Result<Vec<LogEntry>, DaemonClientError> {
        let mut target = format!("/v1/logs?follow={}", u8::from(follow));
        if let Some(since) = since {
            target.push_str(&format!("&since={since}"));
        }
        let (_, _, body) = self.request_raw("GET", &target, None)?;
        parse_ndjson(&body)
    }

    /// `GET /v1/routing/logs` as NDJSON lines.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport, framing or API failure.
    pub fn routing_logs(
        &self,
        since: Option<usize>,
    ) -> Result<Vec<RoutingLogEntry>, DaemonClientError> {
        let mut target = String::from("/v1/routing/logs");
        if let Some(since) = since {
            target.push_str(&format!("?since={since}"));
        }
        let (_, _, body) = self.request_raw("GET", &target, None)?;
        parse_ndjson(&body)
    }

    /// `GET /v1/events` as NDJSON lines.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport, framing or API failure.
    pub fn events(&self) -> Result<Vec<EventEntry>, DaemonClientError> {
        let (_, _, body) = self.request_raw("GET", "/v1/events", None)?;
        parse_ndjson(&body)
    }

    /// `POST /v1/logs/clear`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn clear_logs(&self) -> Result<LogClearResponse, DaemonClientError> {
        self.request_json("POST", "/v1/logs/clear", Some(b"{}"))
    }

    /// `POST /v1/routing/logs/clear`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn clear_routing_logs(&self) -> Result<LogClearResponse, DaemonClientError> {
        self.request_json("POST", "/v1/routing/logs/clear", Some(b"{}"))
    }

    /// `POST /v1/events/clear`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn clear_events(&self) -> Result<LogClearResponse, DaemonClientError> {
        self.request_json("POST", "/v1/events/clear", Some(b"{}"))
    }

    /// `GET /v1/spans` sorted retained flow spans.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on transport or API failure.
    pub fn spans(&self) -> Result<Vec<FlowSpan>, DaemonClientError> {
        self.request_json("GET", "/v1/spans", None)
    }
}

fn encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Reader over one server-sent NDJSON stream.
pub struct DaemonStream {
    reader: BufReader<ControlStream>,
}

impl std::fmt::Debug for DaemonStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DaemonStream")
            .field("reader", &"control stream")
            .finish()
    }
}

impl DaemonStream {
    /// Set a read timeout for subsequent line reads (used for polling/cancellation).
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] when the transport timeout cannot be set.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), DaemonClientError> {
        self.reader
            .get_mut()
            .set_read_timeout(timeout)
            .map_err(|error| DaemonClientError::Protocol(error.to_string()))
    }

    /// Read the next JSON line; returns `None` when the stream closes cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonClientError`] on I/O or JSON failure.
    pub fn next_json<T: DeserializeOwned>(&mut self) -> Result<Option<T>, DaemonClientError> {
        loop {
            let mut line = String::new();
            let read = self
                .reader
                .read_line(&mut line)
                .map_err(|error| DaemonClientError::Protocol(format!("stream read: {error}")))?;
            if read == 0 {
                return Ok(None);
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            return serde_json::from_str(trimmed)
                .map(Some)
                .map_err(|error| DaemonClientError::Protocol(format!("stream JSON: {error}")));
        }
    }
}

fn parse_ndjson<T: DeserializeOwned>(body: &str) -> Result<Vec<T>, DaemonClientError> {
    let mut entries = Vec::new();
    for line in body.lines().filter(|line| !line.trim().is_empty()) {
        entries
            .push(serde_json::from_str(line).map_err(|error| {
                DaemonClientError::Protocol(format!("invalid NDJSON: {error}"))
            })?);
    }
    Ok(entries)
}

/// Local preferences keyed by catalogue ID. Region and ping are user observations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GamePreference {
    /// Catalogue ID or a local custom label prefixed with custom:.
    pub id: String,
    /// Optional player-reported region.
    pub region: String,
    /// Player-reported match latency.
    pub ping_ms: Option<u32>,
    /// Allow verified game priority or select an app for the custom preset.
    pub priority: bool,
    /// Keep app short replies or media startup prioritized in every preset, including Custom.
    #[serde(default)]
    pub always_priority: bool,
}

/// Route choice for a user-defined app or one of its destinations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomAppRoute {
    /// Keep the configured routing decision.
    #[default]
    Default,
    /// Send matching flows directly outside the VPN.
    Direct,
    /// Force matching flows through the configured VPN outbound.
    Vpn,
    /// Keep normal routing and record observed destinations for rule creation.
    Observe,
}

/// Destination-scoped rule for an observed custom app host or address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDestinationRule {
    /// Exact host, domain suffix or IP address observed for this app.
    pub destination: String,
    /// Route applied to matching flows.
    pub route: CustomAppRoute,
}

/// A user-defined app matched by executable basename with an optional route choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomApp {
    /// Stable identifier prefixed with custom:.
    pub id: String,
    /// Display name shown in Optimizer.
    pub name: String,
    /// Executable basename without a directory, compared case-insensitively.
    pub process: String,
    /// Whole-app route choice.
    #[serde(default)]
    pub route: CustomAppRoute,
    /// Destination overrides created from observed session traffic.
    #[serde(default)]
    pub rules: Vec<CustomDestinationRule>,
}

/// Explicit operation on a user-defined app or one observed destination.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomAppAction {
    /// Operation: `save`, `remove`, `add_rule` or `remove_rule`.
    pub action: String,
    /// Existing custom app id for updates and rule operations.
    pub id: Option<String>,
    /// Display name when creating or renaming a custom app.
    pub name: Option<String>,
    /// Executable basename when creating or updating a custom app.
    pub process: Option<String>,
    /// Route choice for the app or the added destination rule.
    pub route: Option<CustomAppRoute>,
    /// Destination host or IP for a rule operation.
    pub destination: Option<String>,
}

/// User-controlled priority for detected traffic types grouped under Other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficPrioritySettings {
    /// Schedule detected bulk downloads ahead of ordinary traffic.
    #[serde(default = "optimizer_type_priority_default")]
    pub downloads: bool,
    /// Give detected downloads the first turns even above prioritized apps.
    #[serde(default)]
    pub downloads_over_apps: bool,
    /// Schedule detected video and audio streams as playback.
    #[serde(default = "optimizer_type_priority_default")]
    pub video: bool,
    /// Schedule detected image and other media responses ahead of ordinary traffic.
    #[serde(default = "optimizer_type_priority_default")]
    pub media: bool,
}

fn optimizer_type_priority_default() -> bool {
    true
}

impl Default for TrafficPrioritySettings {
    fn default() -> Self {
        Self {
            downloads: optimizer_type_priority_default(),
            downloads_over_apps: false,
            video: optimizer_type_priority_default(),
            media: optimizer_type_priority_default(),
        }
    }
}

/// An explicit operation on a daemon-observed download endpoint.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadChoice {
    /// Session and endpoint revision displayed with this suggestion.
    pub token: String,
    /// Compare paths, use direct, or return to configured routing.
    pub action: String,
}

/// Saved application scheduling preset. Game priority remains independently configurable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizerProfile {
    /// Recognize short interactions and media automatically.
    #[default]
    Auto,
    /// Use the ordinary flow scheduler outside games and voice.
    Balanced,
    /// Keep acceleration for games and small voice packets only.
    Gaming,
    /// Favor developer tools and coding assistants.
    Developer,
    /// Favor communication and assistants.
    Work,
    /// Favor media startup and recurring segments.
    Streaming,
    /// Use the saved per-application selections.
    Custom,
    /// Favor categories chosen by the user like a personal Auto preset.
    CustomAuto,
}

/// Local game controls. Omitting the pause leaves its deadline unchanged.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GamingOptions {
    /// Fetch missing service lists for this catalogue title only.
    pub load_geo: Option<String>,
    /// Update just the application preset, independently of the session switches.
    pub profile: Option<OptimizerProfile>,
    /// Compare or change one session-local download route, independently of priority.
    pub download: Option<DownloadChoice>,
    /// Save this title independently of session-wide switches.
    pub preference: Option<GamePreference>,
    /// Save, remove or refine a user-defined app rule.
    pub custom_app: Option<CustomAppAction>,
    /// Update priority for detected traffic types in Other.
    pub traffic_priority: Option<TrafficPrioritySettings>,
    /// Save the activity categories favored by the Custom Auto preset.
    pub auto_categories: Option<Vec<String>>,
    /// Allow priority for verified game sockets.
    pub enabled: bool,
    /// Start or clear the temporary Windows download filter.
    pub pause_updates: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_game_preferences_default_always_priority_to_false() {
        let legacy: GamePreference =
            serde_json::from_str(r#"{"id":"telegram","region":"","ping_ms":null,"priority":true}"#)
                .unwrap();
        assert!(legacy.priority);
        assert!(!legacy.always_priority);
        assert_eq!(
            serde_json::to_value(&legacy).unwrap()["always_priority"],
            false
        );
    }

    #[test]
    fn dock_visibility_preserves_legacy_settings_and_round_trips() {
        let mut window: WindowSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(window.dock_visibility, DockVisibility::Always);
        assert!(
            serde_json::to_value(&window)
                .unwrap()
                .get("dock_visibility")
                .is_none()
        );
        for mode in [DockVisibility::WhenVisible, DockVisibility::Never] {
            window.dock_visibility = mode;
            let saved = serde_json::to_string(&window).unwrap();
            assert_eq!(
                serde_json::from_str::<WindowSettings>(&saved).unwrap(),
                window
            );
        }
        assert!(
            serde_json::from_str::<WindowSettings>(r#"{"dock_visibility":"sometimes"}"#).is_err()
        );
    }

    struct MockBackend;

    impl DaemonBackend for MockBackend {
        fn balancer_status(&self) -> Result<BalancerStatusResponse, DaemonError> {
            Ok(BalancerStatusResponse {
                generation: Some(7),
                groups: vec![BalancerGroupView {
                    tag: "pool".into(),
                    strategy: BalancerStrategyView::LeastPing,
                    members: vec!["peer-a".into()],
                    fallback: None,
                    last_selection: None,
                }],
                outbounds: vec![BalancerOutboundView {
                    tag: "peer-a".into(),
                    health: BalancerHealth::Healthy,
                    age_ms: Some(5),
                    latency_ms: Some(20),
                    samples: Some(1),
                    failures: Some(0),
                }],
            })
        }

        fn status(&self) -> Result<StatusResponse, DaemonError> {
            Ok(StatusResponse {
                state: "idle".to_string(),
                generation: 1,
                ..StatusResponse::default()
            })
        }
        fn up(&self, request: UpRequest) -> Result<StatusResponse, DaemonError> {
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
            Ok(Vec::new())
        }
        fn profile_groups(&self) -> Result<ProfileGroupsResponse, DaemonError> {
            Ok(ProfileGroupsResponse {
                groups: vec![ProfileGroupView {
                    name: "local".to_string(),
                    count: 0,
                    active: false,
                    subscription_managed: false,
                }],
            })
        }
        fn create_profile_group(
            &self,
            request: ProfileGroupRequest,
        ) -> Result<ProfileGroupsResponse, DaemonError> {
            Ok(ProfileGroupsResponse {
                groups: vec![
                    ProfileGroupView {
                        name: "local".to_string(),
                        count: 0,
                        active: false,
                        subscription_managed: false,
                    },
                    ProfileGroupView {
                        name: request.name,
                        count: 0,
                        active: false,
                        subscription_managed: false,
                    },
                ],
            })
        }
        fn assign_profile_group(
            &self,
            profile: &str,
            request: ProfileGroupRequest,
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
        fn import_profile(&self, request: ImportRequest) -> Result<ImportResponse, DaemonError> {
            Ok(ImportResponse {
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
            request: CheckRequest,
        ) -> Result<CheckResponse, DaemonError> {
            Ok(CheckResponse {
                valid: !request.source.is_empty(),
                diagnostics: Vec::new(),
            })
        }
        fn update_profile(
            &self,
            name: &str,
            request: UpdateProfileRequest,
        ) -> Result<ImportResponse, DaemonError> {
            Ok(ImportResponse {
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
            request: FormatProfileRequest,
        ) -> Result<FormatProfileResponse, DaemonError> {
            Ok(FormatProfileResponse {
                formatted: request.source,
                changed: false,
            })
        }
        fn export_profile(&self, name: &str, format: &str) -> Result<ExportResponse, DaemonError> {
            Ok(ExportResponse {
                name: name.to_string(),
                format: format.to_string(),
                content: String::new(),
            })
        }
        fn subscriptions(&self) -> Result<SubscriptionListResponse, DaemonError> {
            Ok(SubscriptionListResponse {
                subscriptions: Vec::new(),
            })
        }
        fn create_subscription(
            &self,
            request: CreateSubscriptionRequest,
        ) -> Result<SubscriptionView, DaemonError> {
            Ok(SubscriptionView {
                name: request.name,
                url_hash: "sha256:00".to_string(),
                interval_secs: request.interval_secs.unwrap_or(3600),
                enabled: request.enabled.unwrap_or(true),
                allow_private: request.allow_private.unwrap_or(false),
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
            _request: UpdateSubscriptionRequest,
        ) -> Result<SubscriptionView, DaemonError> {
            Ok(SubscriptionView {
                name: name.to_string(),
                url_hash: "sha256:00".to_string(),
                interval_secs: 3600,
                enabled: true,
                allow_private: false,
                filters: SubscriptionFilters::default(),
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
        ) -> Result<SubscriptionListResponse, DaemonError> {
            Ok(SubscriptionListResponse {
                subscriptions: Vec::new(),
            })
        }
        fn update_subscription_now(
            &self,
            name: &str,
        ) -> Result<SubscriptionUpdateResponse, DaemonError> {
            Ok(SubscriptionUpdateResponse {
                subscription: SubscriptionView {
                    name: name.to_string(),
                    url_hash: "sha256:00".to_string(),
                    interval_secs: 3600,
                    enabled: true,
                    allow_private: false,
                    filters: SubscriptionFilters::default(),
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
        ) -> Result<SubscriptionCancelResponse, DaemonError> {
            Ok(SubscriptionCancelResponse { cancelled: false })
        }
        fn settings(&self) -> Result<SettingsResponse, DaemonError> {
            Ok(SettingsResponse {
                settings: SettingsDocument::default(),
                capabilities: Vec::new(),
            })
        }
        fn update_settings(
            &self,
            settings: SettingsDocument,
        ) -> Result<SettingsResponse, DaemonError> {
            Ok(SettingsResponse {
                settings,
                capabilities: Vec::new(),
            })
        }
        fn reset_settings(&self) -> Result<SettingsResponse, DaemonError> {
            Ok(SettingsResponse {
                settings: SettingsDocument::default(),
                capabilities: Vec::new(),
            })
        }
        fn backup_settings(&self, include_secrets: bool) -> Result<SettingsBackup, DaemonError> {
            Ok(SettingsBackup {
                include_secrets,
                ..SettingsBackup::default()
            })
        }
        fn restore_settings(
            &self,
            backup: SettingsBackup,
        ) -> Result<SettingsResponse, DaemonError> {
            Ok(SettingsResponse {
                settings: backup.settings,
                capabilities: Vec::new(),
            })
        }
        fn settings_capabilities(&self) -> Result<SettingsCapabilitiesResponse, DaemonError> {
            Ok(SettingsCapabilitiesResponse {
                capabilities: Vec::new(),
            })
        }
        fn traffic(&self) -> Result<TrafficSnapshot, DaemonError> {
            Ok(TrafficSnapshot {
                at: 1,
                bytes_up: 0,
                bytes_down: 0,
                session_bytes_up: 0,
                session_bytes_down: 0,
                active_connections: 0,
            })
        }
        fn connections(&self) -> Result<ConnectionsResponse, DaemonError> {
            Ok(ConnectionsResponse {
                connections: Vec::new(),
                total: 0,
                generation: 1,
                recent: Vec::new(),
                summary: Default::default(),
                apps: Vec::new(),
            })
        }
        fn tests(&self) -> Result<TestListResponse, DaemonError> {
            Ok(TestListResponse {
                jobs: Vec::new(),
                concurrency: 4,
            })
        }
        fn create_test(&self, request: TestRequest) -> Result<TestJobView, DaemonError> {
            Ok(TestJobView {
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
        fn test_job(&self, id: u64) -> Result<TestJobView, DaemonError> {
            Ok(TestJobView {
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
        fn cancel_test(&self, id: u64) -> Result<TestJobView, DaemonError> {
            Ok(TestJobView {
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
        fn proxy_status(&self) -> Result<ProxyStatusResponse, DaemonError> {
            Ok(ProxyStatusResponse {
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
            query: RouteResolveQuery,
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
            query: RouteResolveQuery,
        ) -> Result<RouteTraceResponse, DaemonError> {
            Ok(RouteTraceResponse {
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
        fn dns_query(&self, request: DnsQueryRequest) -> Result<DnsQueryResponse, DaemonError> {
            Ok(DnsQueryResponse {
                name: request.name,
                qtype: request.qtype.unwrap_or_else(|| "A".to_string()),
                status: "ok".to_string(),
                answers: vec!["192.0.2.1".to_string()],
                source: Some("upstream".to_string()),
                server: Some("test".to_string()),
                detail: None,
                cache_entries: 1,
                route_outbound: Some("proxy".to_string()),
                route_rule: Some(0),
                route_stage: Some("domain".to_string()),
                resolver_address: Some("udp://192.0.2.53:53".to_string()),
                resolver_path: Some("tunnel".to_string()),
                latency_ms: 4,
            })
        }
        fn dns_status(&self) -> Result<DnsStatusResponse, DaemonError> {
            Ok(DnsStatusResponse {
                mode: "disabled".to_string(),
                servers: Vec::new(),
                final_server: None,
                cache_entries: 0,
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
            Ok(DnsFlushResponse { entries_dropped: 0 })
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
        fn events(&self) -> Result<Vec<EventEntry>, DaemonError> {
            Ok(vec![EventEntry {
                at: 1,
                kind: "up".to_string(),
                detail: "profile=test".to_string(),
            }])
        }
    }

    fn temp_socket(name: &str) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(windows_pipe_path(Some(&format!(
                "test-{}-{name}",
                std::process::id()
            ))))
        }
        #[cfg(unix)]
        {
            std::env::temp_dir().join(format!(
                "ordonnanz-control-test-{}-{name}.sock",
                std::process::id()
            ))
        }
    }

    fn start_server(name: &str) -> (PathBuf, DaemonClient) {
        let path = temp_socket(name);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&path);
        let backend = Arc::new(MockBackend) as Arc<dyn DaemonBackend>;
        let thread_path = path.clone();
        std::thread::spawn(move || {
            let _ = serve_control_socket(&thread_path, backend);
        });
        for _ in 0..100 {
            #[cfg(unix)]
            if path.exists() {
                break;
            }
            #[cfg(windows)]
            if control_endpoint_available(&path) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        (path.clone(), DaemonClient::new(path))
    }

    #[test]
    fn peer_authorization_requires_the_same_uid() {
        assert!(authorize_peer(1000, 1000).is_ok());
        let error = authorize_peer(1001, 1000).expect_err("other uid refused");
        assert_eq!(error.code, "EPRIV");
        assert_eq!(error.exit, EXIT_NOPERM);
        assert_eq!(error.status_code(), 403);
    }

    #[test]
    fn socket_is_owner_only_and_serves_typed_endpoints() {
        let (path, client) = start_server("typed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let metadata = std::fs::metadata(&path).expect("metadata");
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }

        let mut request = LiveUpdateRequest {
            transaction: "a".repeat(32),
            action: "prepare".into(),
        };
        assert!(request.valid());
        assert!(client.live_update(&request).is_err());
        request.action = "../worker".into();
        assert!(!request.valid());
        request.action = "0.1.0".into();
        request.transaction.clear();
        assert!(!request.valid());
        let status = client.status().expect("status");
        assert_eq!(status.state, "idle");
        let up = client
            .up(&UpRequest {
                profile: Some("work".to_string()),
                wait: Some(true),
                ..UpRequest::default()
            })
            .expect("up");
        assert_eq!(up.state, "active");
        assert_eq!(up.profile.as_deref(), Some("work"));

        let missing = client
            .up(&UpRequest {
                profile: Some("missing".to_string()),
                wait: None,
                ..UpRequest::default()
            })
            .expect_err("missing profile");
        assert_eq!(missing.exit_code(), 1);
        assert!(
            matches!(missing, DaemonClientError::Api(DaemonError { ref code, .. }) if code == "ENOENT")
        );

        let applied = client
            .apply(&ApplyRequest {
                config: serde_json::json!({"config_version": 1}),
                dry_run: true,
            })
            .expect("apply");
        assert!(applied.dry_run && !applied.applied);

        let route = client
            .resolve_route("example.com", "tcp", 443)
            .expect("route");
        assert_eq!(route.outbound, "proxy");
        assert_eq!(route.rule, Some(0));
        let balancers = client.balancer_status().expect("balancer health");
        assert_eq!(balancers.generation, Some(7));
        assert_eq!(balancers.groups[0].members, ["peer-a"]);
        assert_eq!(balancers.outbounds[0].health, BalancerHealth::Healthy);
        assert_eq!(balancers.outbounds[0].latency_ms, Some(20));
        assert_eq!(client.dns_status().expect("dns").mode, "disabled");
        assert_eq!(client.dns_flush().expect("flush").entries_dropped, 0);
        let probe_error = client
            .dns_probe(&DnsProbeRequest::default())
            .expect_err("mock backend does not probe public DNS");
        assert!(matches!(
            probe_error,
            DaemonClientError::Api(ref error) if error.code == "ENOTSUP"
        ));
        assert_eq!(
            client
                .probe(&ProbeRequest::default())
                .expect("probe")
                .timeout_secs,
            3
        );
        assert_eq!(client.logs(false, None).expect("logs").len(), 1);
        assert_eq!(client.events().expect("events")[0].kind, "up");
        let traffic = client.traffic().expect("traffic");
        assert_eq!(traffic.session_bytes_up, 0);
        let usage = client.traffic_usage().expect("traffic usage");
        assert_eq!(usage.lifetime_bytes_up, 0);
        assert!(usage.profiles.is_empty());
        assert_eq!(client.clear_logs().expect("clear logs").entries_cleared, 0);
        assert_eq!(
            client
                .clear_routing_logs()
                .expect("clear routing logs")
                .entries_cleared,
            0
        );
        assert_eq!(
            client.clear_events().expect("clear events").entries_cleared,
            0
        );

        let down = client.down(&DownRequest::default()).expect("down");
        assert_eq!(down.state, "idle");
        #[cfg(unix)]
        let _ = std::fs::remove_file(&path);
        let _ = path;
    }

    #[test]
    fn malformed_and_unknown_requests_use_the_error_envelope() {
        let (path, client) = start_server("errors");
        let error = client
            .request_raw("GET", "/v1/nope", None)
            .expect_err("404");
        assert!(
            matches!(error, DaemonClientError::Api(DaemonError { ref code, .. }) if code == "ENOENT"),
            "{error:?}"
        );
        let error = client
            .request_raw("POST", "/v1/apply", Some(b"{not json"))
            .expect_err("invalid JSON");
        assert!(
            matches!(error, DaemonClientError::Api(DaemonError { ref code, .. }) if code == "EINVAL"),
            "{error:?}"
        );
        let error = client
            .request_raw("GET", "/v1/routes/resolve", None)
            .expect_err("missing target");
        assert_eq!(error.exit_code(), 64);
        let error = client
            .request_raw("GET", "/v1/routes/resolve?target=a&network=icmp", None)
            .expect_err("bad network");
        assert_eq!(error.exit_code(), 64);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&path);
        let _ = path;
    }
    #[test]
    fn legacy_option_sidebar_moves_with_the_current_navigation() {
        let legacy = [
            ("connection", "alt+1"),
            ("profiles", "alt+2"),
            ("logs", "alt+3"),
            ("connections", "alt+4"),
            ("testing", "alt+5"),
            ("routing", "alt+6"),
            ("routing-system", "alt+7"),
            ("route-tester", "alt+8"),
            ("dns", "alt+9"),
            ("core", "alt+0"),
            ("settings", "alt+s"),
            ("monitoring", "alt+m"),
        ];
        let mut settings = ShortcutsSettings {
            bindings: legacy
                .into_iter()
                .map(|(id, chord)| (format!("desktop.nav.{id}"), chord.to_string()))
                .collect(),
            ..ShortcutsSettings::default()
        };
        let mut personalized = settings.clone();
        personalized
            .bindings
            .insert("desktop.nav.logs".to_string(), "alt+l".to_string());
        let expected = personalized.clone();
        personalized.migrate_legacy_sidebar();
        assert_eq!(personalized, expected);

        settings.migrate_legacy_sidebar();
        assert_eq!(settings.bindings["desktop.nav.connections"], "alt+3");
        assert_eq!(settings.bindings["desktop.nav.routing"], "alt+4");
        assert_eq!(settings.bindings["desktop.nav.routing-system"], "alt+5");
        assert_eq!(settings.bindings["desktop.nav.route-tester"], "alt+6");
        assert_eq!(settings.bindings["desktop.nav.core"], "alt+7");
        assert_eq!(settings.bindings["desktop.nav.logs"], "alt+8");
        assert_eq!(settings.bindings["desktop.nav.settings"], "alt+s");
        assert_eq!(settings.bindings["desktop.nav.monitoring"], "alt+m");
        assert!(!settings.bindings.contains_key("desktop.nav.testing"));
        assert!(!settings.bindings.contains_key("desktop.nav.dns"));
        let migrated = settings.clone();
        settings.migrate_legacy_sidebar();
        assert_eq!(settings, migrated);
    }

    #[test]
    fn shortcut_chords_follow_the_canonical_grammar() {
        for valid in [
            "",
            "?",
            "q",
            "1",
            "alt+1",
            "alt+,",
            "f1",
            "tab",
            "shift+tab",
            "ctrl+shift+c",
            "ctrl+alt+shift+meta+k",
            "meta+space",
            "pageup",
        ] {
            assert!(
                is_valid_shortcut_chord(valid),
                "expected `{valid}` to be a valid shortcut chord"
            );
        }
        for invalid in [
            "Ctrl+K",
            "ctrl++k",
            "+k",
            "ctrl+",
            "shift+ctrl+k",
            "ctrl+ctrl+k",
            "ctrl+unknown",
            "ctrl+aa",
            "k+",
            " ",
            "ctrl+shift+question",
        ] {
            assert!(
                !is_valid_shortcut_chord(invalid),
                "expected `{invalid}` to be rejected"
            );
        }
        let defaults = ShortcutsSettings::default();
        assert!(defaults.enabled);
        assert!(defaults.show_hints);
        assert!(defaults.vim_keys);
        assert!(
            defaults.bindings.is_empty(),
            "settings store overrides only; defaults come from the host platform"
        );
        for platform in [ShortcutPlatform::Macos, ShortcutPlatform::WindowsLinux] {
            let bindings = default_shortcut_bindings_for(platform);
            let unique: std::collections::BTreeSet<&String> = bindings.values().collect();
            assert_eq!(
                unique.len(),
                bindings.len(),
                "{platform:?} defaults must be unique"
            );
            for (action, chord) in &bindings {
                assert!(
                    is_valid_shortcut_chord(chord),
                    "invalid default {action}: {chord}"
                );
            }
        }
        let macos = default_shortcut_bindings_for(ShortcutPlatform::Macos);
        assert_eq!(
            macos.get("desktop.nav.connection").map(String::as_str),
            Some("meta+1")
        );
        assert_eq!(
            macos.get("desktop.nav.settings").map(String::as_str),
            Some("meta+,")
        );
        assert_eq!(
            macos.get("desktop.connection.toggle").map(String::as_str),
            Some("shift+meta+c")
        );
        assert_eq!(
            macos.get("desktop.nav.monitoring").map(String::as_str),
            Some("shift+meta+m")
        );
        let windows_linux = default_shortcut_bindings_for(ShortcutPlatform::WindowsLinux);
        assert_eq!(
            windows_linux
                .get("desktop.nav.connection")
                .map(String::as_str),
            Some("ctrl+1")
        );
        assert_eq!(
            windows_linux
                .get("desktop.nav.settings")
                .map(String::as_str),
            Some("ctrl+,")
        );
        assert_eq!(
            windows_linux
                .get("desktop.connection.toggle")
                .map(String::as_str),
            Some("ctrl+shift+c")
        );
        for (action, chord) in [
            ("tui.vim.up", "k"),
            ("tui.vim.down", "j"),
            ("tui.vim.prev-tab", "h"),
            ("tui.vim.next-tab", "l"),
            ("tui.vim.top", "g"),
            ("tui.vim.bottom", "shift+g"),
        ] {
            assert_eq!(
                macos.get(action).map(String::as_str),
                Some(chord),
                "Vim key {action} is shared across platforms"
            );
            assert_eq!(windows_linux.get(action).map(String::as_str), Some(chord));
        }
        let host = default_shortcut_bindings();
        let expected = if cfg!(target_os = "macos") {
            ShortcutPlatform::Macos
        } else {
            ShortcutPlatform::WindowsLinux
        };
        assert_eq!(host, default_shortcut_bindings_for(expected));
    }

    #[test]
    fn connection_auto_recovery_defaults_on_and_round_trips() {
        let settings = ConnectionSettings::default();
        assert!(settings.auto_recovery);
        let legacy: ConnectionSettings = serde_json::from_str("{}").expect("legacy settings");
        assert!(legacy.auto_recovery);
        let mut disabled = settings.clone();
        disabled.auto_recovery = false;
        let json = serde_json::to_string(&disabled).expect("serialize settings");
        let parsed: ConnectionSettings = serde_json::from_str(&json).expect("parse settings");
        assert!(!parsed.auto_recovery);
    }

    #[test]
    fn endpoint_schema_matches_the_pinned_fixture() {
        let raw = include_str!("../../../tests/fixtures/daemon/control-api.json");
        let fixture: serde_json::Value = serde_json::from_str(raw).expect("fixture json");
        assert_eq!(fixture["socket_mode"], "0600");
        assert_eq!(fixture["api_prefix"], "/v1");
        assert_eq!(fixture["peer_auth"], "SO_PEERCRED uid equals daemon euid");
        let endpoints = fixture["endpoints"].as_array().expect("endpoints");
        let rendered = serde_json::to_value(ENDPOINTS).expect("schema json");
        assert_eq!(serde_json::Value::Array(endpoints.clone()), rendered);
        let envelope = &fixture["error_envelope"];
        assert_eq!(envelope["error"]["code"], "EPRIV");
        assert_eq!(envelope["error"]["exit"], EXIT_NOPERM);
    }
}
