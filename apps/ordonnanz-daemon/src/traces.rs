//! Bounded flow ledger for the daemon control API: spans plus live-connection views.
//!
//! One daemon-owned ledger records active flows and a bounded recent history (at most 512
//! completed flows), assigns public flow ids across capture origins, and derives the
//! `/v1/connections` snapshot, session outcome summaries and per-app usage. Span records
//! mirror flow lifecycle milestones for `/v1/spans`. No packet payload, credential, HTTP path
//! or command line ever enters the ledger.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ordonnanz_client_core::{FlowKey, FlowObserver, FlowRouteInfo, Transport};
use ordonnanz_control::daemon::{
    AppUsageView, ConnectionView, ConnectionsResponse, ConnectionsSummary, FlowByteTotals,
    FlowDecisionCounts, FlowSessionBytes,
};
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
    public_id: u64,
    decision: FlowDecision,
    app_key: AppAggregateKey,
    metered_up: u64,
    metered_down: u64,
    attribution: Option<FlowAttributionTuple>,
}

/// Live and recent flow state protected by one ledger lock.
struct LedgerState {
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
        let (attribution, app) = match outcome {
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
        };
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
        for mapping in state.native.values_mut() {
            if mapping.public_id == public_flow_id {
                mapping.app_key = new_key.clone();
            }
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
        state.spans.open(public_id, metadata, at_ms).ok()?;
        state.next_flow_id = state.next_flow_id.saturating_add(1);
        state.native.insert(
            (origin, native_id),
            FlowMapping {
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
        let (public_id, previous) = match state.native.get_mut(&(origin, native_id)) {
            Some(mapping) => {
                let previous = mapping.decision;
                mapping.decision = decision;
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
            let Some(mapping) = state.native.get(&(origin, native_id)).cloned() else {
                return;
            };
            if mapping.decision == FlowDecision::Block {
                return;
            }
            if state
                .spans
                .add_bytes(mapping.public_id, bytes_up, bytes_down)
                .is_err()
            {
                return;
            }
            if let Some(entry) = state.native.get_mut(&(origin, native_id)) {
                entry.metered_up = entry.metered_up.saturating_add(bytes_up);
                entry.metered_down = entry.metered_down.saturating_add(bytes_down);
            }
            add_session_bytes(
                &mut state.session_bytes,
                mapping.decision,
                bytes_up,
                bytes_down,
            );
            let app = state.touch_app(&mapping.app_key);
            app.bytes_up = app.bytes_up.saturating_add(bytes_up);
            app.bytes_down = app.bytes_down.saturating_add(bytes_down);
            (mapping.decision, bytes_up, bytes_down)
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
            (decision, remaining_up, remaining_down)
        };
        if let Some(traffic) = &self.traffic {
            traffic(settled.0, settled.1, settled.2);
        }
    }
}

impl AttributionResultSink for FlowLedger {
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
        if !self.apps.contains_key(key) && self.apps.len() >= MAX_APP_AGGREGATES {
            let oldest = self
                .apps
                .iter()
                .min_by_key(|(_, aggregate)| aggregate.last_touch)
                .map(|(existing, _)| existing.clone());
            if let Some(oldest) = oldest {
                self.apps.remove(&oldest);
            }
        }
        self.app_touch = self.app_touch.saturating_add(1);
        let touched = self.app_touch;
        let aggregate = self.apps.entry(key.clone()).or_default();
        aggregate.last_touch = touched;
        aggregate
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
