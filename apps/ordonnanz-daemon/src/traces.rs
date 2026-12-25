//! Bounded flow ledger for the daemon control API: spans plus live-connection views.
//!
//! One daemon-owned ledger records active flows and a bounded recent history (at most 512
//! completed flows), assigns public flow ids across capture origins, and derives the
//! `/v1/connections` snapshot, session outcome summaries and per-app usage. Span records
//! mirror flow lifecycle milestones for `/v1/spans`. No packet payload, credential, HTTP path
//! or command line ever enters the ledger.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ordonnanz_client_core::flows::{
    AppFocus, AppRouteHint, AppRoutePolicy, FocusSignal, TrafficPriority,
};
use ordonnanz_client_core::netstack::Admission;
use ordonnanz_client_core::{FlowKey, FlowObserver, FlowRouteInfo, Transport};
use ordonnanz_control::daemon::OptimizerProfile;
use ordonnanz_control::daemon::{
    AppUsageView, ConnectionView, ConnectionsResponse, ConnectionsSummary, CustomApp,
    CustomAppRoute, FlowByteTotals, FlowDecisionCounts, FlowSessionBytes,
};
use ordonnanz_gaming::catalog::{Group, by_id};
use ordonnanz_observe::{
    FlowAppView, FlowAttribution, FlowDecision, FlowIngress, FlowSpan, FlowState, SpanEvent,
    SpanMetadata, SpanRecorder,
};
use ordonnanz_platform::attribution::{
    AttributionMiss, AttributionOutcome, AttributionResolver, SocketTransport,
};

use crate::attribution::{AttributionHandle, AttributionRequest, AttributionResultSink};
use crate::routing_log::RoutingLogStore;
use crate::traffic::DecisionTrafficSink;

/// Completed-flow history retained by the ledger (same bound as the span recorder).
const MAX_RECENT: usize = 512;
/// Maximum per-app session aggregates retained by the ledger.
const MAX_APP_AGGREGATES: usize = 256;
/// Ledger-native correlation origin for local/system-proxy flows.
const LOCAL_PROXY_ORIGIN: &str = "local_proxy";

/// Client-side socket tuple saved for later best-effort process attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlowAttributionTuple {
    /// Socket transport used for platform table matching.
    pub transport: SocketTransport,
    /// Client-side local endpoint that owns the flow inside the app.
    pub client: SocketAddr,
    /// Remote endpoint the app socket is connected to (target or local listener).
    pub remote: SocketAddr,
}

/// Active native flow correlation and live byte deltas for close reconciliation.
#[derive(Debug, Clone)]
struct FlowMapping {
    focus: Option<Arc<FocusSignal>>,
    protection: Option<Arc<AtomicBool>>,
    interactive: Option<Arc<AtomicBool>>,
    communication: bool,
    small_replies: u8,
    last_upload: Option<Instant>,
    last_game_reply: Option<Instant>,
    title: Option<&'static str>,
    custom_app: Option<String>,
    web: Option<(&'static str, &'static str)>,
    game: bool,
    signal: Option<tokio::sync::watch::Sender<Option<bool>>>,
    route_signal: Option<tokio::sync::watch::Sender<Option<AppRoutePolicy>>>,
    sent: Option<Instant>,
    reply_ms: Option<u64>,
    public_id: u64,
    decision: FlowDecision,
    app_key: AppAggregateKey,
    metered_up: u64,
    metered_down: u64,
    attribution: Option<FlowAttributionTuple>,
}

#[derive(Default)]
struct Optimizer {
    geo: crate::optimizer_geo::GeoIndex,
    geo_loading: Option<String>,
    geo_error: Option<String>,
    profile: OptimizerProfile,
    auto_categories: std::collections::BTreeSet<String>,
    selected: std::collections::BTreeSet<String>,
    always: std::collections::BTreeSet<String>,
}

impl Optimizer {
    fn apply(&self, flow: &FlowMapping, enabled: bool) {
        let Some(signal) = &flow.focus else { return };
        let id = flow.title.or_else(|| flow.web.map(|(id, _)| id));
        let hint = id
            .and_then(by_id)
            .filter(|title| enabled && !title.game && title.id != "lan")
            .map_or(AppFocus::Standard, |title| {
                use OptimizerProfile::*;
                let group = title.group;
                let always = self.always.contains(title.id);
                let active = always
                    || match self.profile {
                        Auto => !matches!(group, Group::Downloads | Group::Gaming),
                        Balanced => group == Group::Communication,
                        Gaming => false,
                        Work => matches!(group, Group::Communication | Group::Ai),
                        Developer => matches!(group, Group::Development | Group::Ai),
                        Streaming => group == Group::Streaming,
                        Custom => self.selected.contains(title.id),
                        CustomAuto => self.auto_categories.contains(group.key()),
                    };
                if !active
                    || matches!(flow.web, Some((_, "geoip")))
                    || (title.id == "discord" && flow.web.is_some())
                {
                    AppFocus::Standard
                } else if group == Group::Streaming {
                    AppFocus::Media
                } else {
                    AppFocus::Responsive
                }
            });
        signal.set(hint);
    }
}

/// One bounded observed destination for a title or custom app in this session.
#[derive(Debug, Clone, Default)]
struct ObservedDestination {
    host: Option<String>,
    ip: String,
    transport: String,
    outbound: Option<String>,
    bytes_up: u64,
    bytes_down: u64,
    last_touch: u64,
}

/// Live and recent flow state protected by one ledger lock.
struct LedgerState {
    optimizer: Optimizer,
    traffic_priority: TrafficPriority,
    custom_apps: BTreeMap<String, CustomApp>,
    observed: BTreeMap<String, BTreeMap<String, ObservedDestination>>,
    excluded_games: std::collections::BTreeSet<String>,
    gaming: bool,
    pause_until: Option<Instant>,
    spans: SpanRecorder,
    native: HashMap<(&'static str, u64), FlowMapping>,
    next_flow_id: u64,
    session: FlowDecisionCounts,
    session_bytes: FlowSessionBytes,
    apps: BTreeMap<AppAggregateKey, AppAggregate>,
    app_touch: u64,
}

/// Attribution key shared by flows of the same app; PID is deliberately excluded.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct AppAggregateKey {
    name: Option<String>,
    executable_path: Option<String>,
    bundle_id: Option<String>,
    attribution: FlowAttribution,
}

impl AppAggregateKey {
    /// Project a flow's metadata into the aggregate key.
    fn from_metadata(metadata: &SpanMetadata) -> Self {
        let attribution = metadata.attribution.unwrap_or_default();
        match &metadata.app {
            Some(app) => Self {
                name: Some(app.name.clone()),
                executable_path: app.executable_path.clone(),
                bundle_id: app.bundle_id.clone(),
                attribution,
            },
            None => Self {
                attribution,
                ..Self::default()
            },
        }
    }

    fn web_service(
        &self,
        domain: Option<&str>,
        destination: Option<&str>,
        geo: &crate::optimizer_geo::GeoIndex,
    ) -> Option<(&'static str, &'static str)> {
        if self.attribution != FlowAttribution::Resolved
            || !crate::gaming::browser_owner(
                self.executable_path.as_deref().or(self.name.as_deref())?,
            )
        {
            return None;
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            if let Some(host) = domain {
                return crate::tun_routing::downloads::browser_service(host)
                    .or_else(|| geo.domain(host).map(|id| (id, "geosite")));
            }
            let ip = destination?.parse::<SocketAddr>().ok()?.ip();
            geo.ip(ip).map(|id| (id, "geoip"))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (domain, destination, geo);
            None
        }
    }

    // Classify once when Connections learns the owner, never from a destination.
    fn gaming_title(&self) -> Option<&'static ordonnanz_gaming::catalog::Title> {
        if self.attribution != FlowAttribution::Resolved {
            return None;
        }
        crate::gaming::owner_title(self.executable_path.as_deref(), self.name.as_deref()).or_else(
            || {
                self.bundle_id
                    .as_deref()
                    .and_then(crate::gaming::bundle_title)
            },
        )
    }

    /// Build the API app view for an aggregate; PID is per-flow, not aggregate-wide.
    fn app_view(&self) -> Option<FlowAppView> {
        self.name.as_ref().map(|name| FlowAppView {
            name: name.clone(),
            executable_path: self.executable_path.clone(),
            bundle_id: self.bundle_id.clone(),
            pid: None,
        })
    }
}

/// Session usage for one attribution key.
#[derive(Debug, Clone, Default)]
struct AppAggregate {
    session_flows: u64,
    bytes_up: u64,
    bytes_down: u64,
    last_touch: u64,
}

fn custom_process(value: &str) -> String {
    let base = value
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(value)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn custom_app_for<'a>(
    apps: &'a BTreeMap<String, CustomApp>,
    key: &AppAggregateKey,
) -> Option<&'a CustomApp> {
    let process = key
        .executable_path
        .as_deref()
        .map(custom_process)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            key.name
                .as_deref()
                .map(custom_process)
                .filter(|value| !value.is_empty())
        })?;
    apps.values()
        .find(|app| custom_process(&app.process) == process)
}

fn route_policy(app: Option<&CustomApp>) -> AppRoutePolicy {
    let Some(app) = app else {
        return AppRoutePolicy::default();
    };
    let whole = match app.route {
        CustomAppRoute::Direct => AppRouteHint::Direct,
        CustomAppRoute::Vpn => AppRouteHint::Vpn,
        CustomAppRoute::Default | CustomAppRoute::Observe => AppRouteHint::Inherit,
    };
    let rules = app
        .rules
        .iter()
        .filter_map(|rule| {
            let hint = match rule.route {
                CustomAppRoute::Direct => AppRouteHint::Direct,
                CustomAppRoute::Vpn => AppRouteHint::Vpn,
                CustomAppRoute::Default | CustomAppRoute::Observe => return None,
            };
            Some((rule.destination.clone(), hint))
        })
        .collect();
    AppRoutePolicy {
        route: whole,
        rules,
    }
}

fn mapping_app_id(mapping: &FlowMapping) -> Option<String> {
    mapping
        .custom_app
        .clone()
        .or_else(|| mapping.title.map(str::to_string))
}

fn record_observed(
    observed: &mut BTreeMap<String, BTreeMap<String, ObservedDestination>>,
    app_touch: &mut u64,
    app_id: &str,
    metadata: &SpanMetadata,
    bytes_up: u64,
    bytes_down: u64,
) {
    let Some(destination) = metadata.destination.as_deref() else {
        return;
    };
    let Ok(address) = destination.parse::<SocketAddr>() else {
        return;
    };
    let host = metadata
        .domain
        .as_deref()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty());
    let transport = metadata.transport.clone().unwrap_or_else(|| "tcp".into());
    let ip = address.ip().to_string();
    let key = format!("{}|{}|{}", host.as_deref().unwrap_or(&ip), ip, transport);
    *app_touch = app_touch.saturating_add(1);
    let touch = *app_touch;
    if !observed.contains_key(app_id) {
        if observed.len() >= 128 {
            return;
        }
        observed.insert(app_id.to_string(), BTreeMap::new());
    }
    let Some(entries) = observed.get_mut(app_id) else {
        return;
    };
    if !entries.contains_key(&key) && entries.len() >= 24 {
        if let Some(oldest) = entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_touch)
            .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest);
        }
    }
    let entry = entries.entry(key).or_insert_with(|| ObservedDestination {
        host: host.clone(),
        ip: ip.clone(),
        transport: transport.clone(),
        ..ObservedDestination::default()
    });
    if host.is_some() {
        entry.host = host;
    }
    if bytes_up > 0 || bytes_down > 0 {
        entry.bytes_up = entry.bytes_up.saturating_add(bytes_up);
        entry.bytes_down = entry.bytes_down.saturating_add(bytes_down);
    }
    if metadata.outbound.is_some() {
        entry.outbound = metadata.outbound.clone();
    }
    entry.last_touch = touch;
}

fn touch_app_entry<'a>(
    apps: &'a mut BTreeMap<AppAggregateKey, AppAggregate>,
    app_touch: &mut u64,
    key: &AppAggregateKey,
) -> &'a mut AppAggregate {
    if !apps.contains_key(key) && apps.len() >= MAX_APP_AGGREGATES {
        let oldest = apps
            .iter()
            .min_by_key(|(_, aggregate)| aggregate.last_touch)
            .map(|(existing, _)| existing.clone());
        if let Some(oldest) = oldest {
            apps.remove(&oldest);
        }
    }
    *app_touch = app_touch.saturating_add(1);
    let touched = *app_touch;
    let aggregate = apps.entry(key.clone()).or_default();
    aggregate.last_touch = touched;
    aggregate
}

/// Shared flow ledger behind daemon flow observers and control endpoints.
pub(crate) struct FlowLedger {
    origin: Instant,
    origin_wall_secs: i64,
    state: Mutex<LedgerState>,
    routing_logs: Option<Arc<RoutingLogStore>>,
    traffic: Option<DecisionTrafficSink>,
    attribution: OnceLock<AttributionHandle>,
}

impl FlowLedger {
    /// Refresh optional hints off the packet path. Only explicit title requests can use the network.
    pub(crate) fn load_geo(
        self: &Arc<Self>,
        dir: std::path::PathBuf,
        title: Option<String>,
        hybrid: bool,
    ) -> Result<(), ordonnanz_control::daemon::DaemonError> {
        use ordonnanz_control::daemon::DaemonError;
        if title.is_none()
            && !["optimizer-sets", "rule-sets"]
                .iter()
                .any(|d| dir.join(d).join("index.json").exists())
        {
            return Ok(());
        }
        let mut tags = Vec::new();
        {
            let mut state = self.lock();
            if let Some(id) = &title {
                let requested = crate::optimizer_geo::tags(id);
                if requested.is_empty() {
                    return Err(DaemonError::invalid("Unknown service list"));
                }
                if state.optimizer.geo_loading.is_some() {
                    return Err(DaemonError::invalid("Service lists are loading"));
                }
                tags = requested
                    .into_iter()
                    .filter(|t| !state.optimizer.geo.loaded.contains(t))
                    .map(str::to_owned)
                    .collect();
            } else if state.optimizer.geo_loading.is_some() {
                return Ok(());
            }
            state.optimizer.geo_loading = Some(title.clone().unwrap_or_default());
        }
        let ledger = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("optimizer-geo".into())
            .spawn(move || {
                if !tags.is_empty() {
                    let _ = crate::routing_bypass::ensure_standard_rule_sets(
                        &dir.join("optimizer-sets"),
                        &tags,
                        hybrid,
                    );
                }
                let geo = crate::optimizer_geo::GeoIndex::read(&dir);
                let Some(ledger) = ledger.upgrade() else {
                    return;
                };
                let mut state = ledger.lock();
                let LedgerState {
                    optimizer,
                    native,
                    spans,
                    gaming,
                    ..
                } = &mut *state;
                optimizer.geo_loading = None;
                if let Some(id) = title {
                    optimizer.geo_error = tags
                        .iter()
                        .any(|tag| !geo.loaded.contains(tag.as_str()))
                        .then_some(id);
                }
                let old = std::mem::replace(&mut optimizer.geo, geo);
                for mapping in native.values_mut() {
                    if mapping.title.is_some() {
                        continue;
                    }
                    if let Some(span) = spans.retained(mapping.public_id) {
                        let web = mapping.app_key.web_service(
                            span.metadata.domain.as_deref(),
                            span.metadata.destination.as_deref(),
                            &optimizer.geo,
                        );
                        if mapping.web != web {
                            mapping.web = web;
                            optimizer.apply(mapping, *gaming);
                        }
                    }
                }
                drop(state);
                drop(old);
            })
            .map_err(|_| {
                self.lock().optimizer.geo_loading = None;
                DaemonError::invalid("Cannot start service list loader")
            })?;
        Ok(())
    }

    /// Create an empty bounded ledger and optionally mirror lifecycle lines to routing logs.
    pub(crate) fn new(
        routing_logs: Option<Arc<RoutingLogStore>>,
        traffic: Option<DecisionTrafficSink>,
    ) -> Self {
        let origin_wall_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| {
                i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
            });
        Self {
            origin: Instant::now(),
            origin_wall_secs,
            state: Mutex::new(LedgerState {
                optimizer: Optimizer::default(),
                traffic_priority: TrafficPriority::default(),
                custom_apps: BTreeMap::new(),
                observed: BTreeMap::new(),
                excluded_games: Default::default(),
                gaming: true,
                pause_until: None,
                spans: SpanRecorder::new(MAX_RECENT),
                native: HashMap::new(),
                next_flow_id: 1,
                session: FlowDecisionCounts::default(),
                session_bytes: FlowSessionBytes::default(),
                apps: BTreeMap::new(),
                app_touch: 0,
            }),
            routing_logs,
            traffic,
            attribution: OnceLock::new(),
        }
    }

    /// Install the bounded platform attribution worker for flows opened after this call.
    pub(crate) fn install_attribution(self: &Arc<Self>, resolver: Arc<AttributionResolver>) {
        let weak: std::sync::Weak<FlowLedger> = Arc::downgrade(self);
        let sink: std::sync::Weak<dyn AttributionResultSink> = weak;
        let handle = crate::attribution::start_worker(resolver, sink);
        let _ = self.attribution.set(handle);
    }

    fn attribution_pending(&self) -> FlowAttribution {
        if self.attribution.get().is_some() {
            FlowAttribution::Pending
        } else {
            FlowAttribution::Unknown
        }
    }

    fn dispatch_attribution(&self, public_flow_id: u64, tuple: &FlowAttributionTuple) {
        let Some(handle) = self.attribution.get() else {
            return;
        };
        let request = AttributionRequest {
            flow_id: public_flow_id,
            transport: tuple.transport,
            local: tuple.client,
            remote: tuple.remote,
        };
        if !handle.submit(request) {
            self.apply_attribution_outcome(
                public_flow_id,
                AttributionOutcome::Unknown(AttributionMiss::LookupFailed),
            );
        }
    }

    fn apply_attribution_outcome(&self, public_flow_id: u64, outcome: AttributionOutcome) {
        let (attribution, app) = owner_view(outcome);
        let mut state = self.lock();
        let Some(span) = state.spans.retained(public_flow_id) else {
            return;
        };
        if span.metadata.attribution != Some(FlowAttribution::Pending) {
            return;
        }
        let old_key = AppAggregateKey::from_metadata(&span.metadata);
        let bytes_up = span.bytes_up;
        let bytes_down = span.bytes_down;
        let new_key = AppAggregateKey {
            name: app.as_ref().map(|value| value.name.clone()),
            executable_path: app.as_ref().and_then(|value| value.executable_path.clone()),
            bundle_id: app.as_ref().and_then(|value| value.bundle_id.clone()),
            attribution,
        };
        let web = new_key.web_service(
            span.metadata.domain.as_deref(),
            span.metadata.destination.as_deref(),
            &state.optimizer.geo,
        );
        if state
            .spans
            .update_metadata_retained(public_flow_id, |metadata| {
                metadata.attribution = Some(attribution);
                metadata.app = app;
            })
            .is_err()
        {
            return;
        }
        let enabled = state.gaming;
        let title = new_key.gaming_title();
        let custom = custom_app_for(&state.custom_apps, &new_key).cloned();
        let eligible = title.is_some_and(|t| t.game && !state.excluded_games.contains(t.id))
            && custom.is_none();
        let observed_meta = state
            .spans
            .retained(public_flow_id)
            .map(|span| span.metadata.clone());
        let mut observed_app = custom.as_ref().map(|app| app.id.clone());
        let policy = route_policy(custom.as_ref());
        let LedgerState {
            native, optimizer, ..
        } = &mut *state;
        for mapping in native.values_mut() {
            if mapping.public_id == public_flow_id {
                mapping.custom_app = custom.as_ref().map(|app| app.id.clone());
                mapping.title = if custom.is_some() {
                    None
                } else {
                    title.map(|t| t.id)
                };
                observed_app = mapping_app_id(mapping).or(observed_app);
                mapping.communication =
                    custom.is_none() && title.is_some_and(|t| t.group == Group::Communication);
                mapping.web = web;
                mapping.game = eligible;
                if let Some(flag) = &mapping.protection {
                    flag.store(
                        custom.is_none() && title.is_some_and(|t| t.protects_socket()),
                        Ordering::Relaxed,
                    );
                }
                if let Some(tx) = &mapping.signal {
                    tx.send_replace(Some(enabled && mapping.game));
                }
                if let Some(tx) = &mapping.route_signal {
                    tx.send_replace(Some(policy.clone()));
                }
                mapping.app_key = new_key.clone();
                optimizer.apply(mapping, enabled);
            }
        }
        if let (Some(app_id), Some(metadata)) = (observed_app, observed_meta) {
            let LedgerState {
                observed,
                app_touch,
                ..
            } = &mut *state;
            record_observed(observed, app_touch, &app_id, &metadata, 0, 0);
        }
        if old_key == new_key {
            return;
        }
        if let Some(old_aggregate) = state.apps.get_mut(&old_key) {
            old_aggregate.session_flows = old_aggregate.session_flows.saturating_sub(1);
            old_aggregate.bytes_up = old_aggregate.bytes_up.saturating_sub(bytes_up);
            old_aggregate.bytes_down = old_aggregate.bytes_down.saturating_sub(bytes_down);
        }
        let remove_old = state.apps.get(&old_key).is_some_and(|aggregate| {
            aggregate.session_flows == 0 && aggregate.bytes_up == 0 && aggregate.bytes_down == 0
        });
        if remove_old {
            state.apps.remove(&old_key);
        }
        let new_aggregate = state.touch_app(&new_key);
        new_aggregate.session_flows = new_aggregate.session_flows.saturating_add(1);
        new_aggregate.bytes_up = new_aggregate.bytes_up.saturating_add(bytes_up);
        new_aggregate.bytes_down = new_aggregate.bytes_down.saturating_add(bytes_down);
    }

    /// Build a TUN flow observer backed by this ledger.
    pub(crate) fn observer(self: &Arc<Self>) -> Arc<dyn FlowObserver> {
        Arc::new(DaemonFlowObserver {
            store: Arc::clone(self),
            origin: "tun",
            ingress: FlowIngress::Tun,
        })
    }

    /// Retained spans (completed plus active) sorted by public flow id.
    pub(crate) fn sorted_spans(&self) -> Vec<FlowSpan> {
        self.lock().spans.sorted_spans()
    }

    /// Number of live non-terminal flows currently tracked by the ledger.
    pub(crate) fn active_count(&self) -> u64 {
        u64::try_from(
            self.lock()
                .spans
                .active()
                .filter(|span| is_live_decision(span))
                .count(),
        )
        .unwrap_or(u64::MAX)
    }

    /// Client-side socket tuple saved for later best-effort attribution.
    #[allow(dead_code)]
    pub(crate) fn attribution_tuple(
        &self,
        origin: &'static str,
        native_id: u64,
    ) -> Option<FlowAttributionTuple> {
        self.lock()
            .native
            .get(&(origin, native_id))
            .and_then(|mapping| mapping.attribution.clone())
    }

    /// Build the `/v1/connections` snapshot for one active runtime generation.
    pub(crate) fn connections(&self, generation: u64) -> ConnectionsResponse {
        let state = self.lock();
        let active: Vec<ConnectionView> = state
            .spans
            .active()
            .filter(|span| is_live_decision(span))
            .map(|span| project_connection(self.origin_wall_secs, span))
            .collect();
        let recent: Vec<ConnectionView> = state
            .spans
            .completed()
            .iter()
            .rev()
            .map(|span| project_connection(self.origin_wall_secs, span))
            .collect();
        let mut active_counts = FlowDecisionCounts::default();
        for view in &active {
            adjust_decision_count(&mut active_counts, view.decision, 1);
        }
        let mut active_apps: BTreeMap<AppAggregateKey, u64> = BTreeMap::new();
        for span in state.spans.active().filter(|span| is_live_decision(span)) {
            if let Some(slot) = active_apps.get_mut(&AppAggregateKey::from_metadata(&span.metadata))
            {
                *slot = slot.saturating_add(1);
            } else {
                active_apps.insert(AppAggregateKey::from_metadata(&span.metadata), 1);
            }
        }
        let mut apps: Vec<AppUsageView> = state
            .apps
            .iter()
            .map(|(key, aggregate)| AppUsageView {
                app: key.app_view(),
                attribution: key.attribution,
                active_flows: active_apps.get(key).copied().unwrap_or(0),
                session_flows: aggregate.session_flows,
                bytes_up: aggregate.bytes_up,
                bytes_down: aggregate.bytes_down,
            })
            .collect();
        apps.sort_by(|left, right| {
            let left_total = left.bytes_up.saturating_add(left.bytes_down);
            let right_total = right.bytes_up.saturating_add(right.bytes_down);
            right_total.cmp(&left_total)
        });
        ConnectionsResponse {
            total: active.len(),
            connections: active,
            generation,
            recent,
            summary: ConnectionsSummary {
                active: active_counts,
                session: state.session.clone(),
                session_bytes: state.session_bytes.clone(),
            },
            apps,
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn lock(&self) -> MutexGuard<'_, LedgerState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Open one native flow for a capture origin, allocating a unique public flow id.
    fn open_native(
        &self,
        origin: &'static str,
        native_id: u64,
        ingress: FlowIngress,
        key: &FlowKey,
    ) -> Option<u64> {
        let transport = match key.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        let target = key.destination.to_string();
        let metadata = SpanMetadata {
            resolved_target: Some(target.clone()),
            transport: Some(transport.to_string()),
            source: Some(key.source.to_string()),
            destination: Some(target.clone()),
            ingress: Some(ingress),
            decision: Some(FlowDecision::Pending),
            attribution: Some(self.attribution_pending()),
            ..SpanMetadata::default()
        };
        let tuple = FlowAttributionTuple {
            transport: attribution_transport(key.transport),
            client: key.source,
            remote: key.destination,
        };
        let public_id = self.open_flow_with_metadata(origin, native_id, metadata)?;
        {
            let mut state = self.lock();
            if let Some(mapping) = state.native.get_mut(&(origin, native_id)) {
                mapping.attribution = Some(tuple.clone());
            }
            let _ = state
                .spans
                .event(public_id, self.elapsed_ms(), SpanEvent::Dial { target });
        }
        self.dispatch_attribution(public_id, &tuple);
        Some(public_id)
    }

    /// Open one flow with explicit metadata; shared by native observers and ledger tests.
    fn open_flow_with_metadata(
        &self,
        origin: &'static str,
        native_id: u64,
        metadata: SpanMetadata,
    ) -> Option<u64> {
        let at_ms = self.elapsed_ms();
        let mut state = self.lock();
        if state.native.contains_key(&(origin, native_id)) {
            return None;
        }
        let public_id = state.next_flow_id;
        let decision = metadata.decision.unwrap_or_default();
        let app_key = AppAggregateKey::from_metadata(&metadata);
        let web = app_key.web_service(
            metadata.domain.as_deref(),
            metadata.destination.as_deref(),
            &state.optimizer.geo,
        );
        state.spans.open(public_id, metadata, at_ms).ok()?;
        state.next_flow_id = state.next_flow_id.saturating_add(1);
        let title = app_key.gaming_title();
        let game = title.is_some_and(|t| t.game && !state.excluded_games.contains(t.id));
        let priority = title.map(|_| state.gaming && game);
        let route_pending = self.attribution.get().is_some();
        state.native.insert(
            (origin, native_id),
            FlowMapping {
                focus: None,
                protection: None,
                title: title.map(|t| t.id),
                custom_app: None,
                communication: title.is_some_and(|t| t.group == Group::Communication),
                web,
                game,
                interactive: None,
                small_replies: 0,
                last_upload: None,
                last_game_reply: None,
                signal: Some(tokio::sync::watch::channel(priority).0),
                route_signal: Some(
                    tokio::sync::watch::channel(if route_pending {
                        None
                    } else {
                        Some(AppRoutePolicy::default())
                    })
                    .0,
                ),
                sent: None,
                reply_ms: None,
                public_id,
                decision,
                app_key: app_key.clone(),
                metered_up: 0,
                metered_down: 0,
                attribution: None,
            },
        );
        adjust_decision_count(&mut state.session, decision, 1);
        let app = state.touch_app(&app_key);
        app.session_flows = app.session_flows.saturating_add(1);
        Some(public_id)
    }

    /// Apply a structured route decision to an active native flow.
    fn decide_native(&self, origin: &'static str, native_id: u64, route: &FlowRouteInfo) {
        let decision = match route.outcome {
            ordonnanz_client_core::FlowOutcome::Direct => FlowDecision::Direct,
            ordonnanz_client_core::FlowOutcome::Proxy => FlowDecision::Proxy,
            ordonnanz_client_core::FlowOutcome::Block => FlowDecision::Block,
        };
        let mut state = self.lock();
        let LedgerState {
            native,
            optimizer,
            gaming,
            ..
        } = &mut *state;
        let (public_id, previous) = match native.get_mut(&(origin, native_id)) {
            Some(mapping) => {
                let previous = mapping.decision;
                mapping.decision = decision;
                if let Some(domain) = route.domain.as_deref() {
                    let web = mapping
                        .app_key
                        .web_service(Some(domain), None, &optimizer.geo);
                    if mapping.web != web {
                        mapping.web = web;
                        optimizer.apply(mapping, *gaming);
                        mapping.last_upload = None;
                        mapping.small_replies = 0;
                        if let Some(flag) = &mapping.interactive {
                            flag.store(false, Ordering::Relaxed);
                        }
                    }
                }
                (mapping.public_id, previous)
            }
            None => return,
        };
        if previous != decision {
            adjust_decision_count(&mut state.session, previous, -1);
            adjust_decision_count(&mut state.session, decision, 1);
        }
        let _ = state.spans.update_metadata(public_id, |metadata| {
            metadata.decision = Some(decision);
            metadata.outbound = Some(route.outbound.clone());
            metadata.balancer = route.balancer.as_ref().map(|group| {
                use ordonnanz_client_core::snapshot::BalancerActivity;
                use ordonnanz_observe::spans::{SpanBalancer, SpanBalancerOutcome};
                let outcome = match group.selection {
                    BalancerActivity::Member(_) => SpanBalancerOutcome::Member,
                    BalancerActivity::Fallback(_) => SpanBalancerOutcome::Fallback,
                    BalancerActivity::Unavailable => SpanBalancerOutcome::Unavailable,
                };
                SpanBalancer {
                    tag: group.tag.clone(),
                    outcome,
                }
            });
            metadata.rule = route.rule;
            metadata.stage = Some(route.stage.clone());
            if route.domain.is_some() {
                metadata.domain = route.domain.clone();
            }
        });
        let observed_app = state
            .native
            .get(&(origin, native_id))
            .and_then(mapping_app_id);
        let observed_meta = state
            .spans
            .retained(public_id)
            .map(|span| span.metadata.clone());
        if let (Some(app_id), Some(metadata)) = (observed_app, observed_meta) {
            let LedgerState {
                observed,
                app_touch,
                ..
            } = &mut *state;
            record_observed(observed, app_touch, &app_id, &metadata, 0, 0);
        }
    }

    /// Open a local/system-proxy flow with its client-side attribution tuple.
    pub(crate) fn open_proxy_flow(
        &self,
        client: SocketAddr,
        listener: SocketAddr,
        destination: &str,
        domain: Option<&str>,
    ) -> Option<u64> {
        let at_ms = self.elapsed_ms();
        let tuple = FlowAttributionTuple {
            transport: SocketTransport::Tcp,
            client,
            remote: listener,
        };
        let public_id = {
            let mut state = self.lock();
            let public_id = state.next_flow_id;
            let metadata = SpanMetadata {
                resolved_target: Some(destination.to_string()),
                transport: Some("tcp".to_string()),
                source: Some(client.to_string()),
                destination: Some(destination.to_string()),
                ingress: Some(FlowIngress::LocalProxy),
                decision: Some(FlowDecision::Pending),
                attribution: Some(self.attribution_pending()),
                domain: domain.map(str::to_string),
                ..SpanMetadata::default()
            };
            let app_key = AppAggregateKey::from_metadata(&metadata);
            state.spans.open(public_id, metadata, at_ms).ok()?;
            state.next_flow_id = state.next_flow_id.saturating_add(1);
            state.native.insert(
                (LOCAL_PROXY_ORIGIN, public_id),
                FlowMapping {
                    focus: None,
                    protection: None,
                    title: None,
                    custom_app: None,
                    communication: false,
                    web: None,
                    game: false,
                    interactive: None,
                    small_replies: 0,
                    last_upload: None,
                    last_game_reply: None,
                    signal: None,
                    route_signal: None,
                    sent: None,
                    reply_ms: None,
                    public_id,
                    decision: FlowDecision::Pending,
                    app_key: app_key.clone(),
                    metered_up: 0,
                    metered_down: 0,
                    attribution: Some(tuple.clone()),
                },
            );
            adjust_decision_count(&mut state.session, FlowDecision::Pending, 1);
            let app = state.touch_app(&app_key);
            app.session_flows = app.session_flows.saturating_add(1);
            public_id
        };
        self.dispatch_attribution(public_id, &tuple);
        Some(public_id)
    }

    /// Apply a structured route decision to one proxy flow.
    pub(crate) fn decide_proxy_flow(&self, public_id: u64, route: &FlowRouteInfo) {
        self.decide_native(LOCAL_PROXY_ORIGIN, public_id, route);
    }

    /// Account live bytes for one proxied flow before it closes.
    pub(crate) fn meter_proxy_flow(&self, public_id: u64, bytes_up: u64, bytes_down: u64) {
        self.meter_native(LOCAL_PROXY_ORIGIN, public_id, bytes_up, bytes_down);
    }

    /// Close one proxied flow and reconcile any unmetered bytes.
    pub(crate) fn close_proxy_flow(
        &self,
        public_id: u64,
        bytes_up: u64,
        bytes_down: u64,
        reason: &str,
    ) {
        self.close_native(LOCAL_PROXY_ORIGIN, public_id, bytes_up, bytes_down, reason);
    }

    /// Account incremental bytes for one active native flow while it is still open.
    fn meter_native(&self, origin: &'static str, native_id: u64, bytes_up: u64, bytes_down: u64) {
        if bytes_up == 0 && bytes_down == 0 {
            return;
        }
        let emitted = {
            let mut state = self.lock();
            let LedgerState {
                native,
                spans,
                gaming,
                apps,
                app_touch,
                observed,
                session_bytes,
                ..
            } = &mut *state;
            let Some(entry) = native.get_mut(&(origin, native_id)) else {
                return;
            };
            let decision = entry.decision;
            if decision == FlowDecision::Block {
                return;
            }
            if spans
                .add_bytes(entry.public_id, bytes_up, bytes_down)
                .is_err()
            {
                return;
            }
            let observed_app = mapping_app_id(entry);
            let observed_meta = spans
                .retained(entry.public_id)
                .map(|span| span.metadata.clone());
            let enabled = *gaming;
            if entry.communication || entry.web == Some(("discord", "voice")) {
                if let Some(flag) = &entry.interactive {
                    // Only the UDP relay subscribes. Larger packets or an
                    // idle uplink end the hint without examining payloads.
                    let now = Instant::now();
                    if entry
                        .last_upload
                        .is_none_or(|at| now.duration_since(at) > std::time::Duration::from_secs(2))
                        || bytes_up.max(bytes_down) > 512
                        || !enabled
                    {
                        entry.small_replies = 0;
                        entry.last_upload = None;
                    }
                    if enabled && bytes_up > 0 && bytes_up <= 512 {
                        entry.last_upload = Some(now);
                    }
                    if bytes_down > 0 && entry.last_upload.is_some() {
                        entry.small_replies = entry.small_replies.saturating_add(1);
                    }
                    flag.store(entry.small_replies >= 3, Ordering::Relaxed);
                }
            }
            if bytes_up > 0 {
                entry.sent.get_or_insert_with(Instant::now);
            }
            if entry.game && enabled && bytes_down > 0 {
                entry.last_game_reply = Some(Instant::now());
            }
            if bytes_down > 0 && entry.reply_ms.is_none() {
                entry.reply_ms = entry.sent.map(|at| at.elapsed().as_millis() as u64);
            }
            entry.metered_up = entry.metered_up.saturating_add(bytes_up);
            entry.metered_down = entry.metered_down.saturating_add(bytes_down);
            let app_key = entry.app_key.clone();
            add_session_bytes(session_bytes, decision, bytes_up, bytes_down);
            let app = touch_app_entry(apps, app_touch, &app_key);
            app.bytes_up = app.bytes_up.saturating_add(bytes_up);
            app.bytes_down = app.bytes_down.saturating_add(bytes_down);
            if let (Some(app_id), Some(metadata)) = (observed_app, observed_meta) {
                record_observed(
                    observed, app_touch, &app_id, &metadata, bytes_up, bytes_down,
                );
            }
            (decision, bytes_up, bytes_down)
        };
        if let Some(traffic) = &self.traffic {
            traffic(emitted.0, emitted.1, emitted.2);
        }
    }

    /// Close the active flow mapped to one native id, updating counters and recent history.
    fn close_native(
        &self,
        origin: &'static str,
        native_id: u64,
        bytes_up: u64,
        bytes_down: u64,
        reason: &str,
    ) {
        let settled = {
            let at_ms = self.elapsed_ms();
            let mut state = self.lock();
            let Some(mapping) = state.native.remove(&(origin, native_id)) else {
                return;
            };
            let public_id = mapping.public_id;
            let observed_app = mapping_app_id(&mapping);
            let observed_meta = state
                .spans
                .retained(public_id)
                .map(|span| span.metadata.clone());
            let previous = mapping.decision;
            let decision = if previous == FlowDecision::Pending {
                FlowDecision::Unknown
            } else {
                previous
            };
            let (bytes_up, bytes_down) = if decision == FlowDecision::Block {
                (0, 0)
            } else {
                (bytes_up, bytes_down)
            };
            if state
                .spans
                .update_metadata(public_id, |metadata| {
                    metadata.decision = Some(decision);
                })
                .is_err()
            {
                return;
            }
            if previous != decision {
                adjust_decision_count(&mut state.session, previous, -1);
                adjust_decision_count(&mut state.session, decision, 1);
            }
            let remaining_up = bytes_up.saturating_sub(mapping.metered_up);
            let remaining_down = bytes_down.saturating_sub(mapping.metered_down);
            if state
                .spans
                .close(public_id, at_ms, remaining_up, remaining_down, reason)
                .is_err()
            {
                return;
            }
            add_session_bytes(
                &mut state.session_bytes,
                decision,
                remaining_up,
                remaining_down,
            );
            let app = state.touch_app(&mapping.app_key);
            app.bytes_up = app.bytes_up.saturating_add(remaining_up);
            app.bytes_down = app.bytes_down.saturating_add(remaining_down);
            if let (Some(app_id), Some(metadata)) = (observed_app, observed_meta) {
                if decision != FlowDecision::Block {
                    let LedgerState {
                        observed,
                        app_touch,
                        ..
                    } = &mut *state;
                    record_observed(
                        observed,
                        app_touch,
                        &app_id,
                        &metadata,
                        remaining_up,
                        remaining_down,
                    );
                }
            }
            (decision, remaining_up, remaining_down)
        };
        if let Some(traffic) = &self.traffic {
            traffic(settled.0, settled.1, settled.2);
        }
    }
}

fn owner_view(outcome: AttributionOutcome) -> (FlowAttribution, Option<FlowAppView>) {
    match outcome {
        AttributionOutcome::Resolved(identity) => (
            FlowAttribution::Resolved,
            Some(FlowAppView {
                name: identity.name,
                executable_path: identity.executable_path,
                bundle_id: identity.bundle_id,
                pid: Some(identity.pid),
            }),
        ),
        AttributionOutcome::Unknown(_) => (FlowAttribution::Unknown, None),
        AttributionOutcome::Unsupported => (FlowAttribution::Unsupported, None),
    }
}

impl AttributionResultSink for FlowLedger {
    fn admission_class(&self, outcome: AttributionOutcome) -> Admission {
        let (attribution, app) = owner_view(outcome);
        let key = AppAggregateKey::from_metadata(&SpanMetadata {
            attribution: Some(attribution),
            app,
            ..Default::default()
        });
        let Some(title) = key.gaming_title() else {
            return Admission::Ordinary;
        };
        let state = self.lock();
        if !state.gaming
            || !title.protects_socket()
            || (title.game && state.excluded_games.contains(title.id))
        {
            Admission::Ordinary
        } else if title.game {
            Admission::Game
        } else {
            Admission::Application
        }
    }

    fn attribution_resolved(&self, public_flow_id: u64, outcome: AttributionOutcome) {
        self.apply_attribution_outcome(public_flow_id, outcome);
    }
}

fn attribution_transport(transport: Transport) -> SocketTransport {
    match transport {
        Transport::Tcp => SocketTransport::Tcp,
        Transport::Udp => SocketTransport::Udp,
    }
}

impl LedgerState {
    /// Touch or insert one bounded app aggregate, evicting least-recently-used when full.
    fn touch_app(&mut self, key: &AppAggregateKey) -> &mut AppAggregate {
        touch_app_entry(&mut self.apps, &mut self.app_touch, key)
    }
}

/// Terminal blocked decisions are not live connections once decided.
fn is_live_decision(span: &FlowSpan) -> bool {
    span.metadata.decision != Some(FlowDecision::Block)
}

/// Convert one span into its API connection projection.
fn project_connection(origin_wall_secs: i64, span: &FlowSpan) -> ConnectionView {
    let started_at = origin_wall_secs
        .saturating_add(i64::try_from(span.opened_at_ms / 1000).unwrap_or(i64::MAX));
    let closed_at = span.closed_at_ms.map(|closed_ms| {
        origin_wall_secs.saturating_add(i64::try_from(closed_ms / 1000).unwrap_or(i64::MAX))
    });
    ConnectionView {
        id: span.flow_id,
        transport: span.metadata.transport.clone().unwrap_or_default(),
        source: span.metadata.source.clone().unwrap_or_default(),
        destination: span.metadata.destination.clone().unwrap_or_default(),
        outbound: span.metadata.outbound.clone().unwrap_or_default(),
        rule: span.metadata.rule,
        bytes_up: span.bytes_up,
        bytes_down: span.bytes_down,
        started_at,
        decision: span.metadata.decision.unwrap_or_default(),
        app: span.metadata.app.clone(),
        attribution: span.metadata.attribution.unwrap_or_default(),
        domain: span.metadata.domain.clone(),
        ingress: span.metadata.ingress,
        stage: span.metadata.stage.clone(),
        state: if span.closed_at_ms.is_some() {
            FlowState::Closed
        } else {
            FlowState::Active
        },
        closed_at,
        close_reason: span.close_reason.clone(),
    }
}

/// Add or remove one count in the bucket for a decision.
fn adjust_decision_count(counts: &mut FlowDecisionCounts, decision: FlowDecision, delta: i64) {
    let slot = match decision {
        FlowDecision::Direct => &mut counts.direct,
        FlowDecision::Proxy => &mut counts.proxy,
        FlowDecision::Block => &mut counts.blocked,
        FlowDecision::Pending => &mut counts.pending,
        FlowDecision::Unknown => &mut counts.unknown,
    };
    if delta >= 0 {
        *slot = slot.saturating_add(u64::try_from(delta).unwrap_or(u64::MAX));
    } else {
        *slot = slot.saturating_sub(delta.unsigned_abs());
    }
}

/// Add byte totals to the bucket for a decision.
fn add_session_bytes(bytes: &mut FlowSessionBytes, decision: FlowDecision, up: u64, down: u64) {
    let bucket: &mut FlowByteTotals = match decision {
        FlowDecision::Direct => &mut bytes.direct,
        FlowDecision::Proxy => &mut bytes.proxy,
        FlowDecision::Block => &mut bytes.blocked,
        FlowDecision::Pending | FlowDecision::Unknown => &mut bytes.unknown,
    };
    bucket.up = bucket.up.saturating_add(up);
    bucket.down = bucket.down.saturating_add(down);
}

struct DaemonFlowObserver {
    store: Arc<FlowLedger>,
    origin: &'static str,
    ingress: FlowIngress,
}

impl DaemonFlowObserver {
    fn log(&self, level: &str, category: &str, message: String) {
        if let Some(routing_logs) = &self.store.routing_logs {
            routing_logs.record(level, category, message);
        }
    }
}

impl FlowObserver for DaemonFlowObserver {
    fn app_focus(&self, id: u64) -> Option<Arc<FocusSignal>> {
        let mut state = self.store.lock();
        let LedgerState {
            native,
            optimizer,
            gaming,
            ..
        } = &mut *state;
        let mapping = native.get_mut(&(self.origin, id))?;
        let signal = mapping.focus.get_or_insert_with(Default::default).clone();
        optimizer.apply(mapping, *gaming);
        Some(signal)
    }

    fn admission(&self, key: &FlowKey) -> Option<tokio::sync::oneshot::Receiver<Admission>> {
        if !self.store.lock().gaming {
            return None;
        }
        self.store.attribution.get()?.admission(
            attribution_transport(key.transport),
            key.source,
            key.destination,
        )
    }

    fn udp_owner_present(&self, id: u64) -> Option<tokio::sync::oneshot::Receiver<Option<bool>>> {
        let (local, remote, pid) = {
            let state = self.store.lock();
            let entry = state.native.get(&(self.origin, id))?;
            let tuple = entry.attribution.as_ref()?;
            let app = state
                .spans
                .retained(entry.public_id)?
                .metadata
                .app
                .as_ref()?;
            (tuple.client, tuple.remote, app.pid?)
        };
        self.store
            .attribution
            .get()?
            .udp_owner_present(local, remote, pid)
    }

    fn udp_protection(&self, id: u64, class: Admission) -> Option<Arc<AtomicBool>> {
        let mut state = self.store.lock();
        let entry = state.native.get_mut(&(self.origin, id))?;
        // Packet priority may change mid-match. Lifetime follows identified ownership.
        let protected = entry
            .title
            .and_then(by_id)
            .is_some_and(|t| t.protects_socket())
            || (entry.app_key.attribution == FlowAttribution::Pending
                && class != Admission::Ordinary);
        let flag = entry
            .protection
            .get_or_insert_with(Default::default)
            .clone();
        flag.store(protected, Ordering::Relaxed);
        Some(flag)
    }

    fn gaming(&self, id: u64) -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
        self.store
            .lock()
            .native
            .get(&(self.origin, id))?
            .signal
            .as_ref()
            .map(|tx| tx.subscribe())
    }
    fn interactive_udp(&self, id: u64) -> Option<Arc<AtomicBool>> {
        let mut state = self.store.lock();
        let entry = state.native.get_mut(&(self.origin, id))?;
        Some(
            entry
                .interactive
                .get_or_insert_with(Default::default)
                .clone(),
        )
    }
    fn app_route(&self, id: u64) -> Option<tokio::sync::watch::Receiver<Option<AppRoutePolicy>>> {
        let state = self.store.lock();
        if state.custom_apps.is_empty() {
            return None;
        }
        state
            .native
            .get(&(self.origin, id))?
            .route_signal
            .as_ref()
            .map(|tx| tx.subscribe())
    }
    fn traffic_priority(&self) -> TrafficPriority {
        self.store.lock().traffic_priority
    }
    fn game_route(&self, id: u64) -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
        let state = self.store.lock();
        if !state.gaming {
            return None;
        }
        Some(
            state
                .native
                .get(&(self.origin, id))?
                .signal
                .as_ref()?
                .subscribe(),
        )
    }

    fn block_background(&self, host: &str) -> bool {
        if !cfg!(target_os = "windows") || !crate::gaming::update_domain(host) {
            return false;
        }
        self.store.lock().pause_applies(Instant::now())
    }

    fn opened(&self, flow_id: u64, key: &FlowKey) {
        let _ = self
            .store
            .open_native(self.origin, flow_id, self.ingress, key);
        self.log(
            "info",
            "inbound",
            format!(
                "inbound/tun[tun-in]: inbound connection from {} to {}",
                key.source, key.destination
            ),
        );
    }

    fn dialed(&self, _flow_id: u64, key: &FlowKey) {
        self.log(
            "info",
            "outbound",
            format!(
                "outbound/vless[active]: outbound connection to {}",
                key.destination
            ),
        );
    }

    fn dial_failed(&self, _flow_id: u64, key: &FlowKey, error: &str) {
        self.log(
            "error",
            "outbound",
            format!(
                "outbound/vless[active]: outbound connection to {} failed: {error}",
                key.destination
            ),
        );
    }

    fn decided(&self, flow_id: u64, _key: &FlowKey, route: &FlowRouteInfo) {
        self.store.decide_native(self.origin, flow_id, route);
    }

    fn metered(&self, flow_id: u64, _key: &FlowKey, bytes_up: u64, bytes_down: u64) {
        self.store
            .meter_native(self.origin, flow_id, bytes_up, bytes_down);
    }

    fn closed(&self, flow_id: u64, key: &FlowKey, bytes_up: u64, bytes_down: u64, reason: &str) {
        self.store
            .close_native(self.origin, flow_id, bytes_up, bytes_down, reason);
        if reason == "error" {
            self.log(
                "warn",
                "connection",
                format!(
                    "connection: connection to {} closed with error",
                    key.destination
                ),
            );
        } else {
            self.log(
                "debug",
                "connection",
                format!(
                    "connection: connection to {} closed ({reason}; up {bytes_up} B, down {bytes_down} B)",
                    key.destination
                ),
            );
        }
    }
}
impl LedgerState {
    fn pause_applies(&self, now: Instant) -> bool {
        self.gaming
            && self.pause_until.is_some_and(|at| at > now)
            && self.native.values().any(|m| {
                m.signal.is_some()
                    && m.game
                    && m.last_game_reply.is_some_and(|at| {
                        now.saturating_duration_since(at) < std::time::Duration::from_secs(10)
                    })
            })
    }
}
impl FlowLedger {
    /// Update priority for detected traffic types without replacing flows.
    pub(crate) fn set_traffic_priority(
        &self,
        priority: ordonnanz_control::daemon::TrafficPrioritySettings,
    ) {
        self.lock().traffic_priority = TrafficPriority {
            downloads: priority.downloads,
            downloads_over_apps: priority.downloads_over_apps,
            video: priority.video,
            media: priority.media,
        };
    }

    pub(crate) fn set_optimizer_profile(&self, profile: OptimizerProfile) {
        let mut state = self.lock();
        state.optimizer.profile = profile;
        for mapping in state.native.values() {
            state.optimizer.apply(mapping, state.gaming);
        }
    }

    /// Update the categories favored by the Custom Auto preset.
    pub(crate) fn set_optimizer_auto_categories(&self, categories: &BTreeSet<String>) {
        let mut state = self.lock();
        state.optimizer.auto_categories = categories.clone();
        let enabled = state.gaming;
        let LedgerState {
            optimizer, native, ..
        } = &mut *state;
        for mapping in native.values() {
            optimizer.apply(mapping, enabled);
        }
    }

    pub(crate) fn set_game_preferences(
        &self,
        prefs: &BTreeMap<String, ordonnanz_control::daemon::GamePreference>,
    ) {
        let mut state = self.lock();
        let excluded: std::collections::BTreeSet<_> = prefs
            .iter()
            .filter(|(_, p)| !p.priority)
            .map(|(id, _)| id.clone())
            .collect();
        let enabled = state.gaming;
        state.optimizer.selected = prefs
            .values()
            .filter(|p| p.priority)
            .map(|p| p.id.clone())
            .collect();
        state.optimizer.always = prefs
            .values()
            .filter(|p| p.always_priority)
            .map(|p| p.id.clone())
            .collect();
        let LedgerState {
            native, optimizer, ..
        } = &mut *state;
        for m in native.values_mut() {
            optimizer.apply(m, enabled);
            let Some(id) = m.title else { continue };
            m.game = !excluded.contains(id)
                && ordonnanz_gaming::catalog::TITLES
                    .iter()
                    .any(|t| t.game && t.id == id);
            if !m.game {
                m.last_game_reply = None;
            }
            if let Some(tx) = &m.signal {
                tx.send_replace(Some(enabled && m.game));
            }
        }
        state.excluded_games = excluded;
    }

    /// Replace custom app rules and refresh route hints on open flows.
    pub(crate) fn set_custom_apps(&self, apps: &BTreeMap<String, CustomApp>) {
        let mut state = self.lock();
        state.custom_apps = apps.clone();
        let enabled = state.gaming;
        let excluded = state.excluded_games.clone();
        let LedgerState {
            native, optimizer, ..
        } = &mut *state;
        for mapping in native.values_mut() {
            let custom = custom_app_for(apps, &mapping.app_key).cloned();
            let title = mapping.app_key.gaming_title();
            mapping.custom_app = custom.as_ref().map(|app| app.id.clone());
            mapping.title = if custom.is_some() {
                None
            } else {
                title.map(|t| t.id)
            };
            mapping.communication =
                custom.is_none() && title.is_some_and(|t| t.group == Group::Communication);
            mapping.game =
                custom.is_none() && title.is_some_and(|t| t.game && !excluded.contains(t.id));
            if let Some(tx) = &mapping.signal {
                tx.send_replace(Some(enabled && mapping.game));
            }
            if let Some(tx) = &mapping.route_signal {
                tx.send_replace(Some(route_policy(custom.as_ref())));
            }
            optimizer.apply(mapping, enabled);
        }
    }

    /// Start a fresh destination discovery list for the next tunnel session.
    pub(crate) fn clear_observed(&self) {
        self.lock().observed.clear();
    }

    pub(crate) fn clear_game_pause(&self) {
        self.lock().pause_until = None;
    }
    pub(crate) fn gaming_status(
        &self,
        active: bool,
        options: Option<ordonnanz_control::daemon::GamingOptions>,
    ) -> Result<serde_json::Value, ordonnanz_control::daemon::DaemonError> {
        use serde_json::json;
        let mut state = self.lock();
        let now = Instant::now();
        if let Some(opts) = options {
            if opts.pause_updates == Some(true)
                && !(cfg!(target_os = "windows") && active && opts.enabled)
            {
                return Err(ordonnanz_control::daemon::DaemonError::invalid(
                    "Update pause requires active Windows TUN gaming",
                ));
            }
            if !opts.enabled || opts.pause_updates == Some(false) {
                state.pause_until = None;
            } else if opts.pause_updates == Some(true) {
                state.pause_until = Some(now + std::time::Duration::from_secs(1800));
            }
            state.gaming = opts.enabled;
            let LedgerState {
                native, optimizer, ..
            } = &mut *state;
            for m in native.values_mut() {
                optimizer.apply(m, opts.enabled);
                if !opts.enabled {
                    m.last_upload = None;
                    m.last_game_reply = None;
                    m.small_replies = 0;
                    if let Some(flag) = &m.interactive {
                        flag.store(false, Ordering::Relaxed);
                    }
                }
                if let Some(tx) = &m.signal {
                    if tx.borrow().is_some() {
                        tx.send_replace(Some(opts.enabled && m.game));
                    }
                }
            }
        }
        if !active {
            state.pause_until = None;
        }
        let by_id: HashMap<_, _> = state
            .native
            .values()
            .filter(|m| m.title.is_some() || m.custom_app.is_some() || m.web.is_some())
            .map(|m| (m.public_id, m))
            .collect();
        let flows: Vec<_> = state
            .spans
            .active()
            .filter(|s| is_live_decision(s))
            .filter_map(|s| {
                let m = by_id.get(&s.flow_id)?;
                let view = project_connection(self.origin_wall_secs, s);
                Some(json!({
                    "id": view.id, "title": m.custom_app.as_deref().or(m.title).or_else(|| m.web.map(|(id, _)| id)),
                    "focus": match m.focus.as_ref().map(|s|s.get()) {
                        Some(AppFocus::Responsive) => "responsive",
                        Some(AppFocus::Media) => "media",
                        _ => "standard",
                    },
                    "geo_match":m.web.map(|(_,kind)|kind).filter(|k|matches!(*k,"geoip"|"geosite")),
                    "source": if m.title.is_some() { "app" } else { "web" },
                    "region_hint": crate::gaming::region_hint(view.domain.as_deref()),
                    "destination": view.destination, "transport": view.transport,
                    "outbound": view.outbound, "stage": view.stage,
                    "first_reply_ms": m.reply_ms,
                    "interactive": m.interactive.as_ref().is_some_and(|flag|flag.load(Ordering::Relaxed))
                        && m.last_upload.is_some_and(|t|t.elapsed()<=std::time::Duration::from_secs(2)),
                    "priority": m.signal.is_some() && m.game && state.gaming,
                    "bytes_down": view.bytes_down, "bytes_up": view.bytes_up
                }))
            })
            .collect();
        let observed: serde_json::Map<String, serde_json::Value> = state
            .observed
            .iter()
            .map(|(app, destinations)| {
                let mut rows: Vec<_> = destinations.values().collect();
                rows.sort_by(|left, right| {
                    right
                        .bytes_up
                        .saturating_add(right.bytes_down)
                        .cmp(&left.bytes_up.saturating_add(left.bytes_down))
                });
                let rows: Vec<_> = rows
                    .into_iter()
                    .map(|entry| {
                        json!({
                            "host": entry.host,
                            "ip": entry.ip,
                            "transport": entry.transport,
                            "outbound": entry.outbound,
                            "bytes_up": entry.bytes_up,
                            "bytes_down": entry.bytes_down,
                        })
                    })
                    .collect();
                (app.clone(), json!(rows))
            })
            .collect();
        Ok(json!({
            "profile": state.optimizer.profile, "active": active, "enabled": state.gaming,
            "update_seconds": state.pause_until.map_or(0, |t| t.saturating_duration_since(now).as_secs()),
            "geo_loaded":state.optimizer.geo.loaded,
            "geo_loading":state.optimizer.geo_loading,
            "geo_error":state.optimizer.geo_error,
            "observed": observed,
            "flows": flows
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_client_core::{FlowKey, Transport};
    use ordonnanz_observe::SpanMetadata;

    fn key() -> FlowKey {
        FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40000".parse().expect("source"),
            "203.0.113.10:443".parse().expect("destination"),
        )
    }

    #[test]
    fn observer_records_open_dial_close_and_bytes_without_payloads() {
        let store = Arc::new(FlowLedger::new(None, None));
        let observer = store.observer();
        let key = key();
        observer.opened(7, &key);
        let active = store.sorted_spans();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].flow_id, 1, "public ids are ledger assigned");
        assert!(active[0].closed_at_ms.is_none());
        assert_eq!(
            active[0].metadata.resolved_target.as_deref(),
            Some("203.0.113.10:443")
        );
        assert!(matches!(active[0].events[0].event, SpanEvent::Dial { .. }));

        observer.closed(7, &key, 12, 34, "eof");
        let closed = store.sorted_spans();
        assert_eq!(closed.len(), 1);
        assert!(closed[0].closed_at_ms.is_some());
        assert_eq!(closed[0].bytes_up, 12);
        assert_eq!(closed[0].bytes_down, 34);
        assert_eq!(closed[0].close_reason.as_deref(), Some("eof"));
        let exported = store.lock().spans.export_ndjson().expect("export");
        assert!(exported.contains("\"eof\""));
        assert!(!exported.contains("password"));
    }

    #[test]
    fn observer_reports_closed_flow_bytes_to_traffic_counters() {
        let counters = Arc::new(crate::traffic::TrafficCounters::default());
        let store = Arc::new(FlowLedger::new(None, Some(counters.decision_sink())));
        let observer = store.observer();
        let key = key();
        observer.opened(9, &key);
        observer.closed(9, &key, 12, 34, "eof");
        assert_eq!(counters.snapshot(), (12, 34));
    }

    #[test]
    fn duplicate_open_is_ignored_and_unknown_close_is_safe() {
        let store = Arc::new(FlowLedger::new(None, None));
        let observer = store.observer();
        let key = key();
        observer.closed(99, &key, 1, 2, "eof");
        observer.opened(1, &key);
        observer.opened(1, &key);
        let spans = store.sorted_spans();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].events.len(), 1);
    }

    #[test]
    fn observer_mirrors_flow_lifecycle_into_redacted_routing_logs() {
        let routing_logs = Arc::new(RoutingLogStore::new(16));
        let store = Arc::new(FlowLedger::new(Some(Arc::clone(&routing_logs)), None));
        let observer = store.observer();
        let key = key();
        observer.opened(3, &key);
        observer.dialed(3, &key);
        observer.closed(3, &key, 5, 7, "eof");
        observer.opened(4, &key);
        observer.dial_failed(4, &key, "dial failed password=super-secret");
        observer.closed(4, &key, 0, 0, "error");
        let entries = routing_logs.entries(None);
        assert!(entries.iter().any(|entry| {
            entry.category == "inbound"
                && entry
                    .message
                    .contains("inbound/tun[tun-in]: inbound connection from 10.0.0.2:40000")
        }));
        assert!(entries.iter().any(|entry| {
            entry.category == "outbound"
                && entry
                    .message
                    .contains("outbound/vless[active]: outbound connection to 203.0.113.10:443")
        }));
        assert!(entries.iter().any(|entry| {
            entry.level == "error"
                && entry.message.contains("failed")
                && !entry.message.contains("super-secret")
        }));
        assert!(entries.iter().any(|entry| {
            entry.category == "connection"
                && entry.level == "warn"
                && entry.message.contains("closed with error")
        }));
    }

    #[test]
    fn connections_snapshot_exposes_active_and_recent_flows() {
        use ordonnanz_observe::{FlowAttribution, FlowDecision, FlowIngress, FlowState};

        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();
        let key = key();
        observer.opened(7, &key);

        let active = ledger.connections(11);
        assert_eq!(active.total, 1);
        assert_eq!(active.generation, 11);
        assert_eq!(active.connections.len(), 1);
        let view = &active.connections[0];
        assert_eq!(view.id, 1);
        assert_eq!(view.transport, "tcp");
        assert_eq!(view.source, "10.0.0.2:40000");
        assert_eq!(view.destination, "203.0.113.10:443");
        assert_eq!(view.decision, FlowDecision::Pending);
        assert_eq!(view.attribution, FlowAttribution::Unknown);
        assert_eq!(view.ingress, Some(FlowIngress::Tun));
        assert_eq!(view.state, FlowState::Active);
        assert!(view.closed_at.is_none());
        assert_eq!(active.summary.active.pending, 1);
        assert_eq!(active.summary.session.pending, 1);
        assert!(active.recent.is_empty());
        assert_eq!(active.apps.len(), 1);
        assert!(active.apps[0].app.is_none());
        assert_eq!(active.apps[0].active_flows, 1);
        assert_eq!(active.apps[0].session_flows, 1);

        observer.closed(7, &key, 12, 34, "eof");
        let closed = ledger.connections(12);
        assert_eq!(closed.total, 0);
        assert!(closed.connections.is_empty());
        assert_eq!(closed.recent.len(), 1);
        let recent = &closed.recent[0];
        assert_eq!(recent.id, 1);
        assert_eq!(recent.state, FlowState::Closed);
        assert_eq!(recent.decision, FlowDecision::Unknown);
        assert_eq!(recent.bytes_up, 12);
        assert_eq!(recent.bytes_down, 34);
        assert_eq!(recent.close_reason.as_deref(), Some("eof"));
        assert!(recent.closed_at.is_some());
        assert_eq!(closed.summary.active.pending, 0);
        assert_eq!(closed.summary.session.pending, 0);
        assert_eq!(closed.summary.session.unknown, 1);
        assert_eq!(closed.summary.session_bytes.unknown.up, 12);
        assert_eq!(closed.summary.session_bytes.unknown.down, 34);
        assert_eq!(closed.apps[0].active_flows, 0);
        assert_eq!(closed.apps[0].bytes_up, 12);
        assert_eq!(closed.apps[0].bytes_down, 34);
    }

    #[test]
    fn public_flow_ids_are_unique_and_recent_history_is_bounded() {
        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();
        let key = key();
        observer.opened(100, &key);
        observer.opened(100, &key);
        let snapshot = ledger.connections(1);
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].id, 1);

        observer.closed(100, &key, 1, 2, "eof");
        observer.opened(100, &key);
        let snapshot = ledger.connections(1);
        assert_eq!(snapshot.connections[0].id, 2, "public ids stay monotonic");
        observer.closed(100, &key, 0, 0, "eof");

        for index in 0..600_u64 {
            observer.opened(1_000 + index, &key);
            observer.closed(1_000 + index, &key, 1, 1, "eof");
        }
        let snapshot = ledger.connections(1);
        assert_eq!(snapshot.recent.len(), 512);
        assert!(
            snapshot
                .recent
                .windows(2)
                .all(|pair| pair[0].id > pair[1].id),
            "recent flows are ordered newest close first"
        );
        assert_eq!(snapshot.recent[0].id, 602);
        assert_eq!(snapshot.recent[511].id, 91);
        assert_eq!(snapshot.summary.session.unknown, 602);
    }

    #[test]
    fn session_aggregates_split_decisions_and_bound_apps() {
        use ordonnanz_observe::{FlowAppView, FlowAttribution, FlowDecision};

        let ledger = Arc::new(FlowLedger::new(None, None));
        let meta = |name: &str, decision: FlowDecision| SpanMetadata {
            transport: Some("tcp".to_string()),
            source: Some("10.0.0.2:40000".to_string()),
            destination: Some("203.0.113.10:443".to_string()),
            decision: Some(decision),
            attribution: Some(FlowAttribution::Resolved),
            app: Some(FlowAppView {
                name: name.to_string(),
                executable_path: Some(format!("/Applications/{name}")),
                bundle_id: None,
                pid: Some(42),
            }),
            ..SpanMetadata::default()
        };

        let direct = ledger
            .open_flow_with_metadata("tun", 1, meta("DirectApp", FlowDecision::Direct))
            .expect("direct opens");
        let proxy = ledger
            .open_flow_with_metadata("tun", 2, meta("ProxyApp", FlowDecision::Proxy))
            .expect("proxy opens");
        let blocked = ledger
            .open_flow_with_metadata("tun", 3, meta("BlockedApp", FlowDecision::Block))
            .expect("blocked opens");
        assert_eq!((direct, proxy, blocked), (1, 2, 3));

        let snapshot = ledger.connections(3);
        assert_eq!(snapshot.summary.active.direct, 1);
        assert_eq!(snapshot.summary.active.proxy, 1);
        assert_eq!(snapshot.total, 2);
        assert_eq!(
            snapshot.summary.active.blocked, 0,
            "blocked attempts are terminal, not live connections"
        );
        assert_eq!(snapshot.summary.session.blocked, 1);
        assert_eq!(snapshot.apps.len(), 3);

        ledger.close_native("tun", 1, 10, 20, "eof");
        ledger.close_native("tun", 2, 30, 40, "eof");
        ledger.close_native("tun", 3, 0, 0, "rejected");
        let snapshot = ledger.connections(4);
        assert_eq!(snapshot.summary.session.direct, 1);
        assert_eq!(snapshot.summary.session.proxy, 1);
        assert_eq!(snapshot.summary.session.blocked, 1);
        assert_eq!(snapshot.summary.session.pending, 0);
        assert_eq!(snapshot.summary.session_bytes.direct.up, 10);
        assert_eq!(snapshot.summary.session_bytes.direct.down, 20);
        assert_eq!(snapshot.summary.session_bytes.proxy.up, 30);
        assert_eq!(snapshot.summary.session_bytes.proxy.down, 40);
        assert_eq!(snapshot.summary.session_bytes.blocked.up, 0);
        assert_eq!(snapshot.recent.len(), 3);
        assert_eq!(
            snapshot.apps[0].app.as_ref().map(|app| app.name.as_str()),
            Some("ProxyApp")
        );
        assert_eq!(snapshot.apps[0].bytes_up + snapshot.apps[0].bytes_down, 70);
        assert_eq!(
            snapshot.apps[1].app.as_ref().map(|app| app.name.as_str()),
            Some("DirectApp")
        );
        assert_eq!(
            snapshot.apps[2].app.as_ref().map(|app| app.name.as_str()),
            Some("BlockedApp")
        );
        assert_eq!(snapshot.apps[0].active_flows, 0);

        for index in 0..300_u32 {
            let name = format!("App{index:03}");
            ledger
                .open_flow_with_metadata(
                    "tun",
                    10_000 + u64::from(index),
                    meta(&name, FlowDecision::Direct),
                )
                .expect("app flow opens");
        }
        let snapshot = ledger.connections(5);
        assert_eq!(snapshot.apps.len(), 256, "app aggregates stay bounded");
    }

    #[test]
    fn metered_deltas_are_reported_live_and_reconciled_at_close() {
        use ordonnanz_observe::{FlowAppView, FlowAttribution, FlowDecision};

        let traffic_events = Arc::new(Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&traffic_events);
        let sink = Arc::new(move |decision: FlowDecision, up: u64, down: u64| {
            sink_events
                .lock()
                .expect("traffic events lock")
                .push((decision, up, down));
        });
        let ledger = Arc::new(FlowLedger::new(None, Some(sink)));
        let observer = ledger.observer();
        let key = key();
        let metadata = SpanMetadata {
            transport: Some("tcp".to_string()),
            source: Some("10.0.0.2:40000".to_string()),
            destination: Some("203.0.113.10:443".to_string()),
            decision: Some(FlowDecision::Direct),
            attribution: Some(FlowAttribution::Resolved),
            app: Some(FlowAppView {
                name: "Browser".to_string(),
                executable_path: Some("/Applications/Browser".to_string()),
                bundle_id: None,
                pid: Some(42),
            }),
            ..SpanMetadata::default()
        };
        let public_id = ledger
            .open_flow_with_metadata("tun", 5, metadata)
            .expect("flow opens");
        assert_eq!(public_id, 1);
        assert_eq!(ledger.active_count(), 1);

        observer.metered(5, &key, 5, 7);
        let live = ledger.connections(1);
        let flow = &live.connections[0];
        assert_eq!((flow.bytes_up, flow.bytes_down), (5, 7));
        assert_eq!(
            (
                live.summary.session_bytes.direct.up,
                live.summary.session_bytes.direct.down
            ),
            (5, 7)
        );
        assert_eq!((live.apps[0].bytes_up, live.apps[0].bytes_down), (5, 7));
        {
            let events = traffic_events.lock().expect("events lock");
            assert_eq!(events.as_slice(), &[(FlowDecision::Direct, 5, 7)]);
        }

        observer.metered(5, &key, 3, 11);
        let live = ledger.connections(2);
        assert_eq!(
            (live.connections[0].bytes_up, live.connections[0].bytes_down),
            (8, 18)
        );
        assert_eq!(
            (
                live.summary.session_bytes.direct.up,
                live.summary.session_bytes.direct.down
            ),
            (8, 18)
        );

        observer.closed(5, &key, 10, 20, "eof");
        let closed = ledger.connections(3);
        assert!(closed.connections.is_empty());
        assert_eq!(ledger.active_count(), 0);
        let recent = &closed.recent[0];
        assert_eq!((recent.bytes_up, recent.bytes_down), (10, 20));
        assert_eq!(
            (
                closed.summary.session_bytes.direct.up,
                closed.summary.session_bytes.direct.down
            ),
            (10, 20)
        );
        assert_eq!(
            (closed.apps[0].bytes_up, closed.apps[0].bytes_down),
            (10, 20)
        );
        let events = traffic_events.lock().expect("events lock");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0], (FlowDecision::Direct, 5, 7));
        assert_eq!(events[1], (FlowDecision::Direct, 3, 11));
        assert_eq!(events[2], (FlowDecision::Direct, 2, 2));
        let total_up: u64 = events.iter().map(|event| event.1).sum();
        let total_down: u64 = events.iter().map(|event| event.2).sum();
        assert_eq!((total_up, total_down), (10, 20));
    }
    #[test]
    fn route_decisions_populate_metadata_and_blocked_attempts_stay_out_of_active_counts() {
        use ordonnanz_client_core::{FlowOutcome, FlowRouteInfo};
        use ordonnanz_observe::FlowDecision;

        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();
        let key = key();
        observer.opened(7, &key);
        observer.decided(
            7,
            &key,
            &FlowRouteInfo {
                balancer: None,
                outcome: FlowOutcome::Proxy,
                outbound: "tunnel".to_string(),
                rule: Some(2),
                stage: "domain".to_string(),
                domain: Some("example.com".to_string()),
            },
        );
        let live = ledger.connections(1);
        assert_eq!(live.connections.len(), 1);
        let view = &live.connections[0];
        assert_eq!(view.decision, FlowDecision::Proxy);
        assert_eq!(view.outbound, "tunnel");
        assert_eq!(view.rule, Some(2));
        assert_eq!(view.stage.as_deref(), Some("domain"));
        assert_eq!(view.domain.as_deref(), Some("example.com"));
        assert_eq!(live.summary.active.proxy, 1);
        assert_eq!(live.summary.active.pending, 0);
        assert_eq!(live.summary.session.proxy, 1);

        observer.closed(7, &key, 5, 6, "eof");
        let done = ledger.connections(2);
        assert_eq!(done.recent[0].decision, FlowDecision::Proxy);
        assert_eq!(done.recent[0].close_reason.as_deref(), Some("eof"));
        assert_eq!(done.summary.session_bytes.proxy.up, 5);
        assert_eq!(done.summary.session_bytes.proxy.down, 6);

        observer.opened(8, &key);
        observer.decided(
            8,
            &key,
            &FlowRouteInfo {
                balancer: None,
                outcome: FlowOutcome::Block,
                outbound: "reject".to_string(),
                rule: Some(1),
                stage: "domain".to_string(),
                domain: Some("blocked.example".to_string()),
            },
        );
        let blocked_live = ledger.connections(3);
        assert!(
            blocked_live.connections.is_empty(),
            "a blocked attempt is terminal and must not appear as an active connection"
        );
        assert_eq!(blocked_live.total, 0);
        assert_eq!(blocked_live.summary.active.blocked, 0);
        assert_eq!(blocked_live.summary.session.blocked, 1);
        assert_eq!(ledger.active_count(), 0);

        observer.closed(8, &key, 0, 0, "rejected");
        let blocked_done = ledger.connections(4);
        let blocked = &blocked_done.recent[0];
        assert_eq!(blocked.decision, FlowDecision::Block);
        assert_eq!(blocked.close_reason.as_deref(), Some("rejected"));
        assert_eq!((blocked.bytes_up, blocked.bytes_down), (0, 0));
        assert_eq!(blocked_done.summary.session_bytes.blocked.up, 0);
    }

    #[test]
    fn blocked_flows_drop_metered_and_closed_bytes_before_traffic_accounting() {
        use ordonnanz_client_core::{FlowOutcome, FlowRouteInfo};

        let events: Arc<Mutex<Vec<(FlowDecision, u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&events);
        let sink: crate::traffic::DecisionTrafficSink = Arc::new(move |decision, up, down| {
            sink_events
                .lock()
                .expect("events lock")
                .push((decision, up, down));
        });
        let ledger = Arc::new(FlowLedger::new(None, Some(sink)));
        let observer = ledger.observer();
        let key = key();
        observer.opened(20, &key);
        observer.decided(
            20,
            &key,
            &FlowRouteInfo {
                balancer: None,
                outcome: FlowOutcome::Block,
                outbound: "reject".to_string(),
                rule: Some(1),
                stage: "ip".to_string(),
                domain: None,
            },
        );
        observer.metered(20, &key, 7, 9);
        observer.closed(20, &key, 7, 9, "rejected");
        let snapshot = ledger.connections(5);
        let blocked = &snapshot.recent[0];
        assert_eq!(blocked.decision, FlowDecision::Block);
        assert_eq!((blocked.bytes_up, blocked.bytes_down), (0, 0));
        assert_eq!(snapshot.summary.session_bytes.blocked.up, 0);
        assert_eq!(snapshot.summary.session_bytes.blocked.down, 0);
        assert!(
            events
                .lock()
                .expect("events lock")
                .iter()
                .all(|(_, up, down)| *up == 0 && *down == 0),
            "no blocked byte delta reaches traffic accounting"
        );
    }
    use ordonnanz_platform::attribution::{
        AttributionTableError, ProcessIdentity, ProcessIdentityTable, SocketOwnerTable,
    };

    #[test]
    fn gaming_counts_live_connection_owners_once_across_ingresses() {
        let ledger = FlowLedger::new(None, None);
        for (id, name, path, bundle, decision) in [
            (1, "Discord", "Discord.exe", None, FlowDecision::Proxy),
            (
                2,
                "Discord Helper",
                "/Applications/Discord.app/Contents/Frameworks/Discord Helper.app/Contents/MacOS/Discord Helper",
                None,
                FlowDecision::Direct,
            ),
            (
                3,
                "Discord",
                "/Applications/Chat.app/Contents/MacOS/Helper",
                Some("com.hnc.Discord"),
                FlowDecision::Proxy,
            ),
            (
                4,
                "Browser",
                "Browser",
                Some("com.hnc.Discord.fake"),
                FlowDecision::Proxy,
            ),
            (5, "Discord", "Discord.exe", None, FlowDecision::Block),
            (6, "Steam", "steam.exe", None, FlowDecision::Proxy),
        ] {
            ledger
                .open_flow_with_metadata(
                    "tun",
                    id,
                    SpanMetadata {
                        attribution: Some(FlowAttribution::Resolved),
                        app: Some(FlowAppView {
                            name: name.into(),
                            executable_path: Some(path.into()),
                            bundle_id: bundle.map(String::from),
                            pid: Some(42),
                        }),
                        domain: Some("discord.com".into()),
                        decision: Some(decision),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let proxy = ledger
            .open_flow_with_metadata(
                LOCAL_PROXY_ORIGIN,
                7,
                SpanMetadata {
                    attribution: Some(FlowAttribution::Pending),
                    ingress: Some(FlowIngress::LocalProxy),
                    ..Default::default()
                },
            )
            .unwrap();
        let discord_ids = || {
            let status = ledger.gaming_status(false, None).unwrap();
            let mut ids: Vec<_> = status["flows"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["title"] == "discord")
                .map(|f| f["id"].as_u64().unwrap())
                .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(discord_ids(), [1, 2, 3]);
        ledger.apply_attribution_outcome(
            proxy,
            AttributionOutcome::Resolved(ProcessIdentity {
                name: "Discord Helper (Renderer)".into(),
                executable_path: None,
                bundle_id: None,
                pid: 43,
            }),
        );
        let mut expected: Vec<_> = ledger
            .connections(1)
            .connections
            .iter()
            .filter(|c| {
                c.app
                    .as_ref()
                    .is_some_and(|a| a.name.starts_with("Discord"))
            })
            .map(|c| c.id)
            .collect();
        expected.sort_unstable();
        assert_eq!(expected, [1, 2, 3, 7]);
        assert_eq!(discord_ids(), expected);
        ledger.close_native("tun", 2, 0, 0, "eof");
        assert_eq!(discord_ids(), [1, 3, 7]);
    }

    #[test]
    fn gaming_separates_browser_voice_from_apps_and_unrelated_tabs() {
        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();
        for (id, name, host) in [
            (1, "Discord.exe", "discord.com"),
            (2, "chrome.exe", "weu.discord.media"),
            (3, "firefox", "discord.com"),
            (4, "chrome.exe", "discord.com.example"),
            (5, "Other.exe", "discord.com"),
            (6, "msedge.exe", "store.steampowered.com"),
            (7, "chrome.exe", "account.ubisoft.com"),
            (8, "chrome.exe", "discord.com"),
        ] {
            let public = ledger
                .open_flow_with_metadata(
                    "tun",
                    id,
                    SpanMetadata {
                        attribution: Some(FlowAttribution::Pending),
                        domain: (id != 2).then(|| host.into()),
                        transport: Some("udp".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            let hint = observer.interactive_udp(id).unwrap();
            let protection = observer.udp_protection(id, Admission::Ordinary).unwrap();
            if id != 8 {
                ledger.apply_attribution_outcome(
                    public,
                    AttributionOutcome::Resolved(ProcessIdentity {
                        name: name.into(),
                        executable_path: Some(name.into()),
                        bundle_id: None,
                        pid: 7,
                    }),
                );
            }
            if id == 2 {
                observer.decided(
                    id,
                    &key(),
                    &FlowRouteInfo {
                        outcome: ordonnanz_client_core::FlowOutcome::Proxy,
                        outbound: "vpn".into(),
                        domain: Some(host.into()),
                        stage: "domain".into(),
                        rule: None,
                        balancer: None,
                    },
                );
            }
            observer.metered(id, &key(), 60, 0);
            for _ in 0..3 {
                observer.metered(id, &key(), 0, 100);
            }
            assert_eq!(
                hint.load(Ordering::Relaxed),
                matches!(id, 1 | 2),
                "flow {id}"
            );
            assert_eq!(protection.load(Ordering::Relaxed), id == 1);
        }
        let status = ledger.gaming_status(true, None).unwrap();
        let flows = status["flows"].as_array().unwrap();
        assert_eq!(flows.len(), 4);
        for (id, title, source) in [
            (1, "discord", "app"),
            (2, "discord", "web"),
            (3, "discord", "web"),
            (6, "steam", "web"),
        ] {
            let row = flows.iter().find(|f| f["id"] == id).unwrap();
            assert_eq!(row["title"], title);
            assert_eq!(row["source"], source);
            assert_eq!(row["priority"], false);
        }
        let hint = observer.interactive_udp(2).unwrap();
        observer.decided(
            2,
            &key(),
            &FlowRouteInfo {
                outcome: ordonnanz_client_core::FlowOutcome::Proxy,
                outbound: "vpn".into(),
                domain: Some("example.org".into()),
                stage: "domain".into(),
                rule: None,
                balancer: None,
            },
        );
        assert!(!hint.load(Ordering::Relaxed));
        let updated = ledger.gaming_status(true, None).unwrap();
        assert_eq!(updated["flows"].as_array().unwrap().len(), 3);
        assert_eq!(ledger.connections(1).total, 8);
    }

    #[test]
    fn optimizer_browser_geo_hints_are_secondary_and_ip_never_prioritizes() {
        use crate::routing_bypass::{RuleSetPayload, store_rule_sets};
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(FlowLedger::new(None, None));
        assert!(
            ledger
                .load_geo(dir.path().into(), Some("unknown".into()), false)
                .is_err()
        );
        let site_rules = br#"{"rules":[{"domain_suffix":["extra.example","youtube.com"]}]}"#;
        let ip_rules = br#"{"rules":[{"ip_cidr":["149.154.167.0/24","10.0.0.0/16","0.0.0.0/0","2606:4700::/32"]}]}"#;
        store_rule_sets(
            &dir.path().join("rule-sets"),
            &[
                RuleSetPayload {
                    tag: "geosite-telegram".into(),
                    bytes: site_rules.to_vec(),
                },
                RuleSetPayload {
                    tag: "geoip-telegram".into(),
                    bytes: ip_rules.to_vec(),
                },
            ],
        )
        .unwrap();
        let observer = ledger.observer();
        let open = |id, name: &str, domain: Option<&str>| {
            let public = ledger
                .open_flow_with_metadata(
                    "tun",
                    id,
                    SpanMetadata {
                        attribution: Some(FlowAttribution::Pending),
                        domain: domain.map(str::to_owned),
                        destination: Some("149.154.167.9:443".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            let signal = observer.app_focus(id).unwrap();
            ledger.apply_attribution_outcome(
                public,
                AttributionOutcome::Resolved(ProcessIdentity {
                    name: name.into(),
                    executable_path: Some(name.into()),
                    bundle_id: None,
                    pid: 1,
                }),
            );
            signal
        };
        let site = open(1, "chrome", Some("web.extra.example"));
        assert_eq!(site.get(), AppFocus::Standard);
        ledger.load_geo(dir.path().into(), None, false).unwrap();
        for _ in 0..200 {
            if ledger.lock().optimizer.geo_loading.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(site.get(), AppFocus::Responsive);
        assert_eq!(open(2, "chrome", None).get(), AppFocus::Standard);
        assert_eq!(
            open(3, "firefox", Some("unrelated.example")).get(),
            AppFocus::Standard
        );
        assert_eq!(
            open(4, "chrome", Some("www.youtube.com")).get(),
            AppFocus::Media
        );
        assert_eq!(open(5, "Other.exe", None).get(), AppFocus::Standard);
        // Browser DNS can arrive after attribution. The live UI must drop an
        // earlier IP estimate even when the new domain is not in any list.
        let late = open(6, "firefox", None);
        let visible = || {
            let status = ledger.gaming_status(true, None).unwrap();
            status["flows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["id"] == 6)
                .cloned()
        };
        let row = visible().unwrap();
        assert_eq!(row["geo_match"], "geoip");
        assert_eq!(row["focus"], "standard");
        assert_eq!(row["priority"], false);
        let resolve = |name: &str| {
            observer.decided(
                6,
                &key(),
                &FlowRouteInfo {
                    outcome: ordonnanz_client_core::FlowOutcome::Proxy,
                    outbound: "vpn".into(),
                    domain: Some(name.into()),
                    stage: "domain".into(),
                    rule: None,
                    balancer: None,
                },
            )
        };
        resolve("unrelated.example");
        assert!(visible().is_none());
        assert_eq!(late.get(), AppFocus::Standard);
        resolve("web.extra.example");
        let row = visible().unwrap();
        assert_eq!(row["geo_match"], "geosite");
        assert_eq!(row["outbound"], "vpn");
        assert_eq!(late.get(), AppFocus::Responsive);
        let state = ledger.lock();
        let web = |id| state.native[&("tun", id)].web;
        assert_eq!(web(1), Some(("telegram", "geosite")));
        assert_eq!(web(2), Some(("telegram", "geoip")));
        assert_eq!(web(3), None);
        assert_eq!(web(5), None);
        assert_eq!(
            state.optimizer.geo.ip("2606:4700::1".parse().unwrap()),
            Some("telegram")
        );
        for addr in ["10.0.0.1", "8.8.8.8"] {
            assert_eq!(state.optimizer.geo.ip(addr.parse().unwrap()), None);
        }
    }

    #[test]
    fn optimizer_live_presets_keep_apps_out_of_game_slots() {
        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();
        let open = |id, name: &str, host: &str| {
            let public = ledger
                .open_flow_with_metadata(
                    "tun",
                    id,
                    SpanMetadata {
                        attribution: Some(FlowAttribution::Pending),
                        domain: Some(host.into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            let focus = observer.app_focus(id).unwrap();
            let voice = observer.interactive_udp(id).unwrap();
            let identity = AttributionOutcome::Resolved(ProcessIdentity {
                name: name.into(),
                executable_path: Some(name.into()),
                bundle_id: None,
                pid: 7,
            });
            assert_ne!(ledger.admission_class(identity.clone()), Admission::Game);
            ledger.apply_attribution_outcome(public, identity);
            observer.metered(id, &key(), 60, 0);
            for _ in 0..3 {
                observer.metered(id, &key(), 0, 100);
            }
            assert_eq!(voice.load(Ordering::Relaxed), id == 1 || id == 2);
            focus
        };
        let telegram = open(1, "Telegram.exe", "example.org");
        let whatsapp = open(2, "WhatsApp.exe", "example.org");
        let agent = open(3, "codex", "example.org");
        let dev = open(4, "docker", "example.org");
        let social = open(5, "firefox", "WWW.INSTAGRAM.COM.");
        let video = open(6, "chrome", "www.youtube.com");
        let unrelated = open(7, "chrome", "web.telegram.org.invalid");
        let sync = open(8, "dropbox", "example.org");
        for hint in [&telegram, &whatsapp, &agent, &dev, &social] {
            assert_eq!(hint.get(), AppFocus::Responsive);
        }
        assert_eq!(video.get(), AppFocus::Media);
        assert_eq!(sync.get(), AppFocus::Standard);
        assert_eq!(unrelated.get(), AppFocus::Standard);
        ledger.set_optimizer_profile(OptimizerProfile::Developer);
        assert_eq!(agent.get(), AppFocus::Responsive);
        assert_eq!(dev.get(), AppFocus::Responsive);
        assert_eq!(telegram.get(), AppFocus::Standard);
        assert_eq!(video.get(), AppFocus::Standard);
        ledger.set_optimizer_profile(OptimizerProfile::Custom);
        assert_eq!(agent.get(), AppFocus::Standard);
        ledger.set_game_preferences(&BTreeMap::from([(
            "codex".into(),
            ordonnanz_control::daemon::GamePreference {
                id: "codex".into(),
                region: String::new(),
                ping_ms: None,
                priority: true,
                always_priority: false,
            },
        )]));
        assert_eq!(agent.get(), AppFocus::Responsive);
        assert_eq!(dev.get(), AppFocus::Standard);
        ledger.set_game_preferences(&BTreeMap::from([
            (
                "codex".into(),
                ordonnanz_control::daemon::GamePreference {
                    id: "codex".into(),
                    region: String::new(),
                    ping_ms: None,
                    priority: true,
                    always_priority: false,
                },
            ),
            (
                "dropbox".into(),
                ordonnanz_control::daemon::GamePreference {
                    id: "dropbox".into(),
                    region: String::new(),
                    ping_ms: None,
                    priority: false,
                    always_priority: true,
                },
            ),
            (
                "youtube".into(),
                ordonnanz_control::daemon::GamePreference {
                    id: "youtube".into(),
                    region: String::new(),
                    ping_ms: None,
                    priority: false,
                    always_priority: true,
                },
            ),
        ]));
        for profile in [
            OptimizerProfile::Auto,
            OptimizerProfile::Balanced,
            OptimizerProfile::Gaming,
            OptimizerProfile::Developer,
            OptimizerProfile::Work,
            OptimizerProfile::Streaming,
            OptimizerProfile::Custom,
        ] {
            ledger.set_optimizer_profile(profile);
            assert_eq!(sync.get(), AppFocus::Responsive, "{profile:?}");
            assert_eq!(video.get(), AppFocus::Media, "{profile:?}");
        }
        ledger.set_optimizer_profile(OptimizerProfile::Balanced);
        assert_eq!(agent.get(), AppFocus::Standard);
        assert_eq!(dev.get(), AppFocus::Standard);
        ledger.set_optimizer_profile(OptimizerProfile::Custom);
        assert_eq!(agent.get(), AppFocus::Responsive);
        assert_eq!(dev.get(), AppFocus::Standard);
        ledger.set_optimizer_profile(OptimizerProfile::Developer);
        assert_eq!(agent.get(), AppFocus::Responsive);
        assert_eq!(dev.get(), AppFocus::Responsive);
        ledger.set_game_preferences(&BTreeMap::new());
        ledger.set_optimizer_profile(OptimizerProfile::CustomAuto);
        ledger.set_optimizer_auto_categories(&BTreeSet::from([
            "communication".to_string(),
            "streaming".to_string(),
        ]));
        assert_eq!(telegram.get(), AppFocus::Responsive);
        assert_eq!(video.get(), AppFocus::Media);
        assert_eq!(agent.get(), AppFocus::Standard);
        assert_eq!(dev.get(), AppFocus::Standard);
        assert_eq!(social.get(), AppFocus::Standard);
        ledger.set_optimizer_auto_categories(&BTreeSet::from(["development".to_string()]));
        assert_eq!(telegram.get(), AppFocus::Standard);
        assert_eq!(video.get(), AppFocus::Standard);
        assert_eq!(agent.get(), AppFocus::Standard);
        assert_eq!(dev.get(), AppFocus::Responsive);
        assert_eq!(ledger.active_count(), 8);
    }

    #[test]
    fn gaming_priority_requires_owner_and_follows_live_switch() {
        let store = Arc::new(FlowLedger::new(None, None));
        let observer = store.observer();
        let key = key();
        let resolve = |id, name: &str| {
            let public = store
                .open_flow_with_metadata(
                    "tun",
                    id,
                    SpanMetadata {
                        attribution: Some(FlowAttribution::Pending),
                        ..SpanMetadata::default()
                    },
                )
                .unwrap();
            let rx = observer.gaming(id).unwrap();
            assert_eq!(*rx.borrow(), None);
            store.apply_attribution_outcome(
                public,
                AttributionOutcome::Resolved(ProcessIdentity {
                    name: name.into(),
                    executable_path: None,
                    bundle_id: None,
                    pid: 1,
                }),
            );
            rx
        };
        let steam = resolve(2, "Steam.exe");
        let chat = resolve(3, "Discord.exe");
        let rx = resolve(1, "RainbowSix.exe");
        let protection = observer.udp_protection(1, Admission::Ordinary).unwrap();
        assert!(protection.load(Ordering::Relaxed));
        assert!(
            observer
                .udp_protection(2, Admission::Ordinary)
                .unwrap()
                .load(Ordering::Relaxed)
        );
        let classify = |name: &str| {
            store.admission_class(AttributionOutcome::Resolved(ProcessIdentity {
                name: name.into(),
                executable_path: None,
                bundle_id: None,
                pid: 3,
            }))
        };
        assert_eq!(classify("Steam.exe"), Admission::Application);
        assert_eq!(classify("Discord.exe"), Admission::Application);
        assert_eq!(classify("RainbowSix.exe"), Admission::Game);
        assert_eq!(classify("Browser.exe"), Admission::Ordinary);
        let steam_hint = observer.interactive_udp(2).unwrap();
        let chat_hint = observer.interactive_udp(3).unwrap();
        for id in [2, 3] {
            observer.metered(id, &key, 80, 0);
            for _ in 0..3 {
                observer.metered(id, &key, 0, 120);
            }
        }
        assert_eq!(*steam.borrow(), Some(false));
        assert_eq!(*chat.borrow(), Some(false));
        assert_eq!(*rx.borrow(), Some(true));
        assert!(!steam_hint.load(Ordering::Relaxed));
        assert!(chat_hint.load(Ordering::Relaxed));
        let report = store.gaming_status(true, None).unwrap();
        let flows = report["flows"].as_array().unwrap();
        assert_eq!(flows.len(), 3);
        assert!(flows.iter().any(|f| f["title"] == "discord"
            && f["interactive"] == true
            && f["priority"] == false));
        observer.metered(3, &key, 0, 1200);
        assert!(!chat_hint.load(Ordering::Relaxed));
        observer.closed(2, &key, 80, 360, "eof");
        observer.closed(3, &key, 80, 1560, "eof");
        assert_eq!(*rx.borrow(), Some(true));
        store.set_game_preferences(&BTreeMap::from([(
            "siege".into(),
            ordonnanz_control::daemon::GamePreference {
                id: "siege".into(),
                region: "EU".into(),
                ping_ms: Some(51),
                priority: false,
                always_priority: false,
            },
        )]));
        assert_eq!(*rx.borrow(), Some(false));
        assert!(
            protection.load(Ordering::Relaxed),
            "disabling scheduling must not drop an owned socket"
        );
        assert_eq!(classify("RainbowSix.exe"), Admission::Ordinary);
        store.set_game_preferences(&BTreeMap::new());
        assert!(protection.load(Ordering::Relaxed));
        assert_eq!(*rx.borrow(), Some(true));
        observer.metered(1, &key, 10, 0);
        observer.metered(1, &key, 0, 20);
        {
            let mut state = store.lock();
            let now = Instant::now();
            state.pause_until = Some(now + std::time::Duration::from_secs(1800));
            assert!(state.pause_applies(now));
            assert!(!state.pause_applies(now + std::time::Duration::from_secs(11)));
        }
        let report = store
            .gaming_status(
                true,
                Some(ordonnanz_control::daemon::GamingOptions {
                    load_geo: None,
                    profile: None,
                    download: None,
                    enabled: false,
                    preference: None,
                    custom_app: None,
                    traffic_priority: None,
                    auto_categories: None,
                    pause_updates: None,
                }),
            )
            .unwrap();
        assert_eq!(*rx.borrow(), Some(false));
        assert_eq!(classify("Steam.exe"), Admission::Ordinary);
        assert!(
            protection.load(Ordering::Relaxed),
            "disabling scheduling must not drop an owned socket"
        );
        assert_eq!(report["flows"][0]["title"], "siege");
        assert!(report["flows"][0]["first_reply_ms"].is_number());
        observer.closed(1, &key, 10, 20, "eof");
        assert_eq!(
            store.gaming_status(true, None).unwrap()["flows"],
            serde_json::json!([])
        );
    }

    #[test]
    fn custom_app_routes_and_observed_destinations_follow_attribution() {
        use ordonnanz_client_core::FlowOutcome;
        use ordonnanz_control::daemon::CustomDestinationRule;
        let store = Arc::new(FlowLedger::new(None, None));
        let observer = store.observer();
        let apps = BTreeMap::from([(
            "custom:AnyDesk".to_string(),
            CustomApp {
                id: "custom:AnyDesk".into(),
                name: "AnyDesk".into(),
                process: "anydesk".into(),
                route: CustomAppRoute::Vpn,
                rules: vec![CustomDestinationRule {
                    destination: "relay.example".into(),
                    route: CustomAppRoute::Direct,
                }],
            },
        )]);
        store.set_custom_apps(&apps);
        let key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40000".parse().unwrap(),
            "203.0.113.10:443".parse().unwrap(),
        );
        let metadata = SpanMetadata {
            transport: Some("tcp".into()),
            source: Some("10.0.0.2:40000".into()),
            destination: Some("203.0.113.10:443".into()),
            domain: Some("api.anydesk.com".into()),
            attribution: Some(FlowAttribution::Pending),
            ..SpanMetadata::default()
        };
        let public = store.open_flow_with_metadata("tun", 7, metadata).unwrap();
        let rx = observer.app_route(7).unwrap();
        assert_eq!(rx.borrow().as_ref().unwrap().route, AppRouteHint::Inherit);
        store.apply_attribution_outcome(
            public,
            AttributionOutcome::Resolved(ProcessIdentity {
                name: "AnyDesk.exe".into(),
                executable_path: Some(r"C:\Program Files\AnyDesk\AnyDesk.exe".into()),
                bundle_id: None,
                pid: 3,
            }),
        );
        let policy = rx.borrow().clone().unwrap();
        assert_eq!(policy.route, AppRouteHint::Vpn);
        assert_eq!(
            policy.hint_for(Some("api.anydesk.com"), "203.0.113.10".parse().unwrap()),
            AppRouteHint::Vpn
        );
        assert_eq!(
            policy.hint_for(Some("relay.example"), "203.0.113.10".parse().unwrap()),
            AppRouteHint::Direct
        );
        let route = FlowRouteInfo {
            balancer: None,
            outcome: FlowOutcome::Proxy,
            outbound: "proxy".into(),
            rule: None,
            stage: "final".into(),
            domain: Some("api.anydesk.com".into()),
        };
        observer.decided(7, &key, &route);
        observer.metered(7, &key, 12, 34);
        let status = store.gaming_status(true, None).unwrap();
        assert_eq!(status["flows"][0]["title"], "custom:AnyDesk");
        let observed = status["observed"]["custom:AnyDesk"].as_array().unwrap();
        assert_eq!(observed[0]["host"], "api.anydesk.com");
        assert_eq!(observed[0]["bytes_up"], 12);
        assert_eq!(observed[0]["bytes_down"], 34);
        assert_eq!(observed[0]["outbound"], "proxy");
        store.set_custom_apps(&BTreeMap::new());
        assert!(observer.app_route(7).is_none());
        assert_eq!(rx.borrow().as_ref().unwrap().route, AppRouteHint::Inherit);
        store.clear_observed();
        assert_eq!(
            store.gaming_status(true, None).unwrap()["observed"],
            serde_json::json!({})
        );
    }

    struct AttributionGate {
        started: bool,
        released: bool,
    }

    struct GateSockets {
        gate: Arc<(Mutex<AttributionGate>, std::sync::Condvar)>,
        pid: u32,
    }

    impl SocketOwnerTable for GateSockets {
        fn owner_pid(
            &self,
            _transport: SocketTransport,
            _local: SocketAddr,
            _remote: SocketAddr,
        ) -> Result<Option<u32>, AttributionTableError> {
            let (lock, signal) = &*self.gate;
            let mut state = lock.lock().expect("attribution gate");
            state.started = true;
            signal.notify_all();
            while !state.released {
                state = signal.wait(state).expect("attribution gate wait");
            }
            Ok(Some(self.pid))
        }
    }

    struct RecordingSockets {
        calls: Arc<Mutex<Vec<(SocketTransport, SocketAddr, SocketAddr)>>>,
        owner: Result<Option<u32>, AttributionTableError>,
    }

    impl SocketOwnerTable for RecordingSockets {
        fn owner_pid(
            &self,
            transport: SocketTransport,
            local: SocketAddr,
            remote: SocketAddr,
        ) -> Result<Option<u32>, AttributionTableError> {
            self.calls
                .lock()
                .expect("socket calls")
                .push((transport, local, remote));
            self.owner
        }
    }

    struct FixedSockets {
        owner: Result<Option<u32>, AttributionTableError>,
    }

    impl SocketOwnerTable for FixedSockets {
        fn owner_pid(
            &self,
            _transport: SocketTransport,
            _local: SocketAddr,
            _remote: SocketAddr,
        ) -> Result<Option<u32>, AttributionTableError> {
            self.owner
        }
    }

    struct FixedProcesses;

    impl ProcessIdentityTable for FixedProcesses {
        fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
            Ok(Some(ProcessIdentity {
                name: "Example".to_string(),
                executable_path: Some("/opt/example/Example".to_string()),
                bundle_id: Some("org.example.app".to_string()),
                pid,
            }))
        }
    }

    fn wait_until(description: &str, mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + std::time::Duration::from_secs(3);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn release_gate(gate: &Arc<(Mutex<AttributionGate>, std::sync::Condvar)>) {
        let (lock, signal) = &**gate;
        lock.lock().expect("attribution gate").released = true;
        signal.notify_all();
    }

    #[tokio::test]
    async fn gaming_idle_lookup_distinguishes_permission_loss_from_closed_or_reused_socket() {
        struct ChangingOwner(Mutex<Result<Option<u32>, AttributionTableError>>);
        impl SocketOwnerTable for ChangingOwner {
            fn owner_pid(
                &self,
                transport: SocketTransport,
                _: SocketAddr,
                _: SocketAddr,
            ) -> Result<Option<u32>, AttributionTableError> {
                assert_eq!(transport, SocketTransport::Udp);
                *self.0.lock().unwrap()
            }
        }
        let owner = Arc::new(ChangingOwner(Mutex::new(Ok(Some(42)))));
        let ledger = Arc::new(FlowLedger::new(None, None));
        ledger.install_attribution(Arc::new(
            AttributionResolver::new(owner.clone(), Arc::new(FixedProcesses))
                .with_cache_ttl(std::time::Duration::ZERO),
        ));
        let observer = ledger.observer();
        let tuple = FlowKey {
            transport: Transport::Udp,
            ..key()
        };
        observer.opened(1, &tuple);
        wait_until("initial owner", || {
            ledger.connections(1).connections[0].app.is_some()
        });
        for (result, expected) in [
            (Ok(Some(42)), Some(true)),
            (Err(AttributionTableError::PermissionDenied), None),
            (Ok(None), Some(false)),
            (Ok(Some(43)), Some(false)),
        ] {
            *owner.0.lock().unwrap() = result;
            let lookup = observer.udp_owner_present(1).unwrap();
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(2), lookup)
                    .await
                    .unwrap()
                    .unwrap(),
                expected
            );
        }
        observer.closed(1, &tuple, 0, 0, "owner-closed");
        assert!(observer.udp_owner_present(1).is_none());
    }

    #[tokio::test]
    async fn gaming_reserve_uses_socket_worker_without_opening_phantom_connections() {
        struct Chat;
        impl ProcessIdentityTable for Chat {
            fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
                Ok(Some(ProcessIdentity {
                    name: "Discord Helper".into(),
                    executable_path: None,
                    bundle_id: None,
                    pid,
                }))
            }
        }
        let ledger = Arc::new(FlowLedger::new(None, None));
        let calls = Arc::new(Mutex::new(Vec::new()));
        ledger.install_attribution(Arc::new(AttributionResolver::new(
            Arc::new(RecordingSockets {
                calls: calls.clone(),
                owner: Ok(Some(42)),
            }),
            Arc::new(Chat),
        )));
        let observer = ledger.observer();
        for transport in [Transport::Tcp, Transport::Udp] {
            let tuple = FlowKey { transport, ..key() };
            let lookup = observer.admission(&tuple).unwrap();
            let class = tokio::time::timeout(std::time::Duration::from_secs(2), lookup)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(class, Admission::Application);
            assert!(calls.lock().unwrap().contains(&(
                attribution_transport(transport),
                tuple.source,
                tuple.destination
            )));
        }
        assert_eq!(ledger.connections(1).total, 0);
    }

    #[test]
    fn slow_attribution_never_blocks_admission_and_moves_pending_bytes_once() {
        let gate = Arc::new((
            Mutex::new(AttributionGate {
                started: false,
                released: false,
            }),
            std::sync::Condvar::new(),
        ));
        let resolver = Arc::new(AttributionResolver::new(
            Arc::new(GateSockets {
                gate: Arc::clone(&gate),
                pid: 4242,
            }),
            Arc::new(FixedProcesses),
        ));
        let ledger = Arc::new(FlowLedger::new(None, None));
        ledger.install_attribution(resolver);
        let observer = ledger.observer();
        let key = key();
        let started = Instant::now();
        observer.opened(7, &key);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "flow admission must not wait for attribution"
        );
        wait_until("attribution worker start", || {
            gate.0.lock().expect("attribution gate").started
        });

        let pending = ledger.connections(1);
        assert_eq!(pending.total, 1);
        assert_eq!(pending.connections[0].attribution, FlowAttribution::Pending);
        assert!(pending.connections[0].app.is_none());
        assert_eq!(pending.apps.len(), 1);
        assert_eq!(pending.apps[0].attribution, FlowAttribution::Pending);
        assert_eq!(pending.apps[0].session_flows, 1);
        assert_eq!(
            (pending.apps[0].bytes_up, pending.apps[0].bytes_down),
            (0, 0)
        );

        observer.metered(7, &key, 10, 20);
        let pending = ledger.connections(2);
        assert_eq!(
            (
                pending.connections[0].bytes_up,
                pending.connections[0].bytes_down
            ),
            (10, 20)
        );
        assert_eq!(
            (pending.apps[0].bytes_up, pending.apps[0].bytes_down),
            (10, 20)
        );

        release_gate(&gate);
        wait_until("resolved attribution", || {
            ledger.connections(3).connections[0].attribution == FlowAttribution::Resolved
        });
        let resolved = ledger.connections(4);
        let flow = &resolved.connections[0];
        assert_eq!(flow.attribution, FlowAttribution::Resolved);
        let app = flow.app.as_ref().expect("resolved app");
        assert_eq!(app.name, "Example");
        assert_eq!(app.executable_path.as_deref(), Some("/opt/example/Example"));
        assert_eq!(app.bundle_id.as_deref(), Some("org.example.app"));
        assert_eq!(app.pid, Some(4242));
        assert_eq!((flow.bytes_up, flow.bytes_down), (10, 20));
        assert_eq!(
            resolved.apps.len(),
            1,
            "pending group must move, not duplicate"
        );
        assert_eq!(resolved.apps[0].attribution, FlowAttribution::Resolved);
        assert_eq!(
            resolved.apps[0].app.as_ref().map(|app| app.name.as_str()),
            Some("Example")
        );
        assert_eq!(resolved.apps[0].session_flows, 1);
        assert_eq!(
            (resolved.apps[0].bytes_up, resolved.apps[0].bytes_down),
            (10, 20)
        );

        observer.metered(7, &key, 5, 6);
        let live = ledger.connections(5);
        assert_eq!(
            (live.connections[0].bytes_up, live.connections[0].bytes_down),
            (15, 26)
        );
        assert_eq!((live.apps[0].bytes_up, live.apps[0].bytes_down), (15, 26));
        observer.closed(7, &key, 15, 26, "eof");
        let closed = ledger.connections(6);
        assert_eq!(
            (closed.recent[0].bytes_up, closed.recent[0].bytes_down),
            (15, 26)
        );
        assert_eq!(
            (closed.apps[0].bytes_up, closed.apps[0].bytes_down),
            (15, 26)
        );
        assert_eq!(closed.apps[0].session_flows, 1);
        ledger.apply_attribution_outcome(
            1,
            AttributionOutcome::Resolved(ProcessIdentity {
                name: "Example".to_string(),
                executable_path: Some("/opt/example/Example".to_string()),
                bundle_id: Some("org.example.app".to_string()),
                pid: 4242,
            }),
        );
        let after = ledger.connections(7);
        assert_eq!((after.apps[0].bytes_up, after.apps[0].bytes_down), (15, 26));
    }

    #[test]
    fn closed_flow_attribution_updates_recent_and_routing_logs_stay_private() {
        let gate = Arc::new((
            Mutex::new(AttributionGate {
                started: false,
                released: false,
            }),
            std::sync::Condvar::new(),
        ));
        let resolver = Arc::new(AttributionResolver::new(
            Arc::new(GateSockets {
                gate: Arc::clone(&gate),
                pid: 4242,
            }),
            Arc::new(FixedProcesses),
        ));
        let routing_logs = Arc::new(RoutingLogStore::new(32));
        let ledger = Arc::new(FlowLedger::new(Some(Arc::clone(&routing_logs)), None));
        ledger.install_attribution(resolver);
        let observer = ledger.observer();
        let key = key();
        observer.opened(8, &key);
        wait_until("attribution worker start", || {
            gate.0.lock().expect("attribution gate").started
        });
        observer.metered(8, &key, 4, 6);
        observer.closed(8, &key, 4, 6, "eof");
        let pending = ledger.connections(1);
        assert_eq!(pending.recent[0].attribution, FlowAttribution::Pending);
        assert_eq!(pending.apps[0].attribution, FlowAttribution::Pending);
        assert_eq!(
            (pending.apps[0].bytes_up, pending.apps[0].bytes_down),
            (4, 6)
        );

        release_gate(&gate);
        wait_until("resolved recent attribution", || {
            ledger.connections(2).recent[0].attribution == FlowAttribution::Resolved
        });
        let done = ledger.connections(3);
        let recent = &done.recent[0];
        assert_eq!(recent.attribution, FlowAttribution::Resolved);
        assert_eq!(
            recent.app.as_ref().map(|app| app.name.as_str()),
            Some("Example")
        );
        assert_eq!((recent.bytes_up, recent.bytes_down), (4, 6));
        assert_eq!(done.apps.len(), 1);
        assert_eq!(done.apps[0].attribution, FlowAttribution::Resolved);
        assert_eq!((done.apps[0].bytes_up, done.apps[0].bytes_down), (4, 6));
        for entry in routing_logs.entries(None) {
            assert!(!entry.message.contains("Example"));
            assert!(!entry.message.contains("/opt/example"));
        }
    }

    #[test]
    fn proxy_flow_attribution_uses_client_listener_tuple() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let resolver = Arc::new(AttributionResolver::new(
            Arc::new(RecordingSockets {
                calls: Arc::clone(&calls),
                owner: Ok(Some(4242)),
            }),
            Arc::new(FixedProcesses),
        ));
        let ledger = Arc::new(FlowLedger::new(None, None));
        ledger.install_attribution(resolver);
        let client: SocketAddr = "127.0.0.1:50123".parse().expect("client");
        let listener: SocketAddr = "127.0.0.1:1080".parse().expect("listener");
        let id = ledger
            .open_proxy_flow(client, listener, "example.com:443", Some("example.com"))
            .expect("proxy flow");
        assert_eq!(id, 1);
        wait_until("proxy attribution", || {
            ledger.connections(1).connections[0].attribution == FlowAttribution::Resolved
        });
        let snapshot = ledger.connections(2);
        assert_eq!(
            snapshot.connections[0].ingress,
            Some(FlowIngress::LocalProxy)
        );
        assert_eq!(
            snapshot.connections[0]
                .app
                .as_ref()
                .map(|app| app.name.as_str()),
            Some("Example")
        );
        assert_eq!(snapshot.apps[0].attribution, FlowAttribution::Resolved);
        let recorded = calls.lock().expect("socket calls");
        assert_eq!(
            recorded.as_slice(),
            &[(SocketTransport::Tcp, client, listener)]
        );
        drop(recorded);
        ledger.close_proxy_flow(id, 0, 0, "eof");
        let done = ledger.connections(3);
        assert_eq!(done.recent[0].attribution, FlowAttribution::Resolved);
        assert_eq!(done.apps[0].session_flows, 1);
    }

    #[test]
    fn attribution_misses_permissions_and_unsupported_are_explicit() {
        let cases: Vec<(Arc<AttributionResolver>, FlowAttribution)> = vec![
            (
                Arc::new(AttributionResolver::new(
                    Arc::new(FixedSockets { owner: Ok(None) }),
                    Arc::new(FixedProcesses),
                )),
                FlowAttribution::Unknown,
            ),
            (
                Arc::new(AttributionResolver::new(
                    Arc::new(FixedSockets {
                        owner: Err(AttributionTableError::PermissionDenied),
                    }),
                    Arc::new(FixedProcesses),
                )),
                FlowAttribution::Unknown,
            ),
            (
                Arc::new(AttributionResolver::unsupported()),
                FlowAttribution::Unsupported,
            ),
        ];
        for (index, (resolver, expected)) in cases.into_iter().enumerate() {
            let ledger = Arc::new(FlowLedger::new(None, None));
            ledger.install_attribution(resolver);
            let observer = ledger.observer();
            let key = key();
            observer.opened(100 + index as u64, &key);
            wait_until("attribution outcome", || {
                ledger.connections(1).connections[0].attribution != FlowAttribution::Pending
            });
            let snapshot = ledger.connections(2);
            let flow = &snapshot.connections[0];
            assert_eq!(flow.attribution, expected);
            assert!(flow.app.is_none());
            assert_eq!(snapshot.apps.len(), 1);
            assert_eq!(snapshot.apps[0].attribution, expected);
            assert!(snapshot.apps[0].app.is_none());
            assert_eq!(snapshot.apps[0].session_flows, 1);
        }
    }

    #[test]
    fn legacy_connections_payloads_deserialize_with_defaults() {
        use ordonnanz_observe::{FlowAttribution, FlowDecision, FlowState};

        let legacy_connection: ordonnanz_control::daemon::ConnectionView = serde_json::from_str(
            r#"{"id":1,"transport":"tcp","source":"10.0.0.2:40000","destination":"203.0.113.10:443","outbound":"proxy","rule":0,"bytes_up":1,"bytes_down":2,"started_at":3}"#,
        )
        .expect("legacy connection");
        assert_eq!(legacy_connection.decision, FlowDecision::Unknown);
        assert_eq!(legacy_connection.attribution, FlowAttribution::Unknown);
        assert_eq!(legacy_connection.state, FlowState::Active);
        assert!(legacy_connection.app.is_none());
        assert!(legacy_connection.domain.is_none());

        let legacy_response: ordonnanz_control::daemon::ConnectionsResponse =
            serde_json::from_str(r#"{"connections":[],"total":0,"generation":7}"#)
                .expect("legacy response");
        assert_eq!(legacy_response.generation, 7);
        assert_eq!(legacy_response.summary, Default::default());
        assert!(legacy_response.recent.is_empty());
        assert!(legacy_response.apps.is_empty());
    }
}
