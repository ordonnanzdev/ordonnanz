//! Per-flow tracing spans (`O-02`).
//!
//! A span is opened when a flow is admitted and closed when it ends, carrying `flow_id`,
//! inbound, outbound, user and resolved target plus ordered milestone events (rule match,
//! DNS answer, dial). Export is deterministic NDJSON sorted by `flow_id` so replay tests can
//! diff traces byte for byte.
//!
//! Invariants: spans never carry credentials or packet payloads; duplicate flow ids and
//! unknown flow ids are refused; close timestamps cannot precede open or prior events, and
//! byte counters saturate rather than overflow.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::flows::{FlowAppView, FlowAttribution, FlowDecision, FlowIngress};

/// Result of selecting a path through an outbound group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanBalancerOutcome {
    /// An eligible member was selected.
    Member,
    /// The configured backup outbound was selected.
    Fallback,
    /// No eligible member or backup was available.
    Unavailable,
}

/// Recorded group and result for an actual flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanBalancer {
    /// Group tag selected by policy.
    pub tag: String,
    /// How the group resolved.
    pub outcome: SpanBalancerOutcome,
}

/// Optional attribution carried by a flow span.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanMetadata {
    /// Inbound tag, when the flow arrived through a named inbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<String>,
    /// Outbound tag selected for the flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    /// Group selection for this flow, when a balancer answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balancer: Option<SpanBalancer>,
    /// Authenticated user/client identifier, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Resolved destination `host:port`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_target: Option<String>,
    /// `tcp` or `udp`, when the flow observation reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Source endpoint (`address:port`) observed for the flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Destination endpoint (`address:port`) observed for the flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Capture path that admitted the flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<FlowIngress>,
    /// Route outcome, once observed or classified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<FlowDecision>,
    /// Best-effort app attribution state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<FlowAttribution>,
    /// Best-effort application identity, never a command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<FlowAppView>,
    /// Destination hostname resolved from DNS or an explicit proxy target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Matched route rule index, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<usize>,
    /// Route decision stage (`domain`, `ip`, `final`, etc.), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
}

/// A milestone inside one flow span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpanEvent {
    /// A routing rule matched.
    Rule {
        /// Rule index when matched, absent for the final outbound.
        #[serde(default)]
        rule: Option<usize>,
        /// Decision stage (`domain`, `ip` or `final`).
        stage: String,
        /// Outbound chosen.
        outbound: String,
    },
    /// A DNS answer was consumed for the flow.
    Dns {
        /// Queried name.
        qname: String,
        /// Resolver tag that answered.
        server: String,
        /// Answer latency in milliseconds.
        ms: u32,
    },
    /// The outbound or upstream dial began.
    Dial {
        /// Destination address or host.
        target: String,
    },
    /// A free-form operator milestone with no payload or secret.
    Note {
        /// Short label.
        label: String,
    },
    /// The flow closed.
    Close {
        /// Why the flow ended (`eof`, `reset`, `quota`, `expiry`, `error`).
        reason: String,
    },
}

/// One timestamped span event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedSpanEvent {
    /// Milliseconds since the recorder origin.
    pub at_ms: u64,
    /// The milestone.
    pub event: SpanEvent,
}

/// One completed or active flow span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSpan {
    /// Flow identifier, unique among open spans.
    pub flow_id: u64,
    /// Attribution fields.
    #[serde(flatten)]
    pub metadata: SpanMetadata,
    /// Open timestamp in milliseconds.
    pub opened_at_ms: u64,
    /// Close timestamp in milliseconds, absent while active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at_ms: Option<u64>,
    /// Bytes sent toward the target.
    #[serde(default)]
    pub bytes_up: u64,
    /// Bytes returned from the target.
    #[serde(default)]
    pub bytes_down: u64,
    /// Close reason, absent while active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    /// Ordered milestone events.
    #[serde(default)]
    pub events: Vec<TimedSpanEvent>,
}

impl FlowSpan {
    /// Duration in milliseconds once closed.
    pub fn duration_ms(&self) -> Option<u64> {
        self.closed_at_ms
            .map(|closed| closed.saturating_sub(self.opened_at_ms))
    }

    /// Total bytes accounted for the flow.
    pub fn total_bytes(&self) -> u64 {
        self.bytes_up.saturating_add(self.bytes_down)
    }
}

/// Why a span operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpanError {
    /// A span with the same flow id is already active.
    #[error("flow span {0} is already open")]
    Duplicate(u64),
    /// No open span has this flow id.
    #[error("flow span {0} is not open")]
    NotFound(u64),
    /// A timestamp is earlier than the span's previous timestamp.
    #[error("span {flow_id} timestamp {at_ms} is earlier than {previous_ms}")]
    Timestamp {
        /// Flow identifier.
        flow_id: u64,
        /// Previous accepted timestamp.
        previous_ms: u64,
        /// Rejected timestamp.
        at_ms: u64,
    },
    /// Exactly one of `bytes_up` or `bytes_down` overflowed when saturating across updates.
    #[error("span {0} byte counters overflowed")]
    Overflow(u64),
}

/// Bounded in-memory span recorder.
#[derive(Debug, Clone)]
pub struct SpanRecorder {
    capacity: usize,
    active: BTreeMap<u64, FlowSpan>,
    completed: Vec<FlowSpan>,
}

impl SpanRecorder {
    /// Create a recorder retaining at most `capacity` completed spans (`0` keeps one).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            active: BTreeMap::new(),
            completed: Vec::new(),
        }
    }

    /// Open a new span at `at_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::Duplicate`] when the flow id is already open.
    pub fn open(
        &mut self,
        flow_id: u64,
        metadata: SpanMetadata,
        at_ms: u64,
    ) -> Result<(), SpanError> {
        if self.active.contains_key(&flow_id) {
            return Err(SpanError::Duplicate(flow_id));
        }
        self.active.insert(
            flow_id,
            FlowSpan {
                flow_id,
                metadata,
                opened_at_ms: at_ms,
                closed_at_ms: None,
                bytes_up: 0,
                bytes_down: 0,
                close_reason: None,
                events: Vec::new(),
            },
        );
        Ok(())
    }

    /// Add a milestone to an open span.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::NotFound`] or [`SpanError::Timestamp`] for an unknown flow or a
    /// timestamp earlier than the last event.
    pub fn event(&mut self, flow_id: u64, at_ms: u64, event: SpanEvent) -> Result<(), SpanError> {
        let span = self
            .active
            .get_mut(&flow_id)
            .ok_or(SpanError::NotFound(flow_id))?;
        let previous = span
            .events
            .last()
            .map_or(span.opened_at_ms, |event| event.at_ms);
        if at_ms < previous {
            return Err(SpanError::Timestamp {
                flow_id,
                previous_ms: previous,
                at_ms,
            });
        }
        span.events.push(TimedSpanEvent { at_ms, event });
        Ok(())
    }

    /// Update metadata on an active span without adding an event or changing its timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::NotFound`] when no active span has this flow id.
    pub fn update_metadata<F>(&mut self, flow_id: u64, update: F) -> Result<(), SpanError>
    where
        F: FnOnce(&mut SpanMetadata),
    {
        let span = self
            .active
            .get_mut(&flow_id)
            .ok_or(SpanError::NotFound(flow_id))?;
        update(&mut span.metadata);
        Ok(())
    }

    /// Look up one retained span, active or completed.
    pub fn retained(&self, flow_id: u64) -> Option<&FlowSpan> {
        self.active
            .get(&flow_id)
            .or_else(|| self.completed.iter().find(|span| span.flow_id == flow_id))
    }

    /// Update metadata on an active or retained completed span without adding an event.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::NotFound`] when no retained span has this flow id.
    pub fn update_metadata_retained<F>(&mut self, flow_id: u64, update: F) -> Result<(), SpanError>
    where
        F: FnOnce(&mut SpanMetadata),
    {
        if let Some(span) = self.active.get_mut(&flow_id) {
            update(&mut span.metadata);
            return Ok(());
        }
        if let Some(span) = self
            .completed
            .iter_mut()
            .find(|span| span.flow_id == flow_id)
        {
            update(&mut span.metadata);
            return Ok(());
        }
        Err(SpanError::NotFound(flow_id))
    }

    /// Add incremental byte deltas to an active span without adding an event.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::NotFound`] when no active span has this flow id.
    pub fn add_bytes(
        &mut self,
        flow_id: u64,
        bytes_up: u64,
        bytes_down: u64,
    ) -> Result<(), SpanError> {
        let span = self
            .active
            .get_mut(&flow_id)
            .ok_or(SpanError::NotFound(flow_id))?;
        span.bytes_up = span.bytes_up.saturating_add(bytes_up);
        span.bytes_down = span.bytes_down.saturating_add(bytes_down);
        Ok(())
    }

    /// Close an open span with byte counts and a reason.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::NotFound`] or [`SpanError::Timestamp`] for an unknown flow or a
    /// close timestamp before the last event.
    pub fn close(
        &mut self,
        flow_id: u64,
        at_ms: u64,
        bytes_up: u64,
        bytes_down: u64,
        reason: impl Into<String>,
    ) -> Result<(), SpanError> {
        let mut span = self
            .active
            .remove(&flow_id)
            .ok_or(SpanError::NotFound(flow_id))?;
        let previous = span
            .events
            .last()
            .map_or(span.opened_at_ms, |event| event.at_ms);
        if at_ms < previous {
            self.active.insert(flow_id, span);
            return Err(SpanError::Timestamp {
                flow_id,
                previous_ms: previous,
                at_ms,
            });
        }
        let reason = reason.into();
        span.events.push(TimedSpanEvent {
            at_ms,
            event: SpanEvent::Close {
                reason: reason.clone(),
            },
        });
        span.closed_at_ms = Some(at_ms);
        span.bytes_up = span.bytes_up.saturating_add(bytes_up);
        span.bytes_down = span.bytes_down.saturating_add(bytes_down);
        span.close_reason = Some(reason);
        self.completed.push(span);
        while self.completed.len() > self.capacity {
            self.completed.remove(0);
        }
        Ok(())
    }

    /// Active spans sorted by flow id.
    pub fn active(&self) -> impl Iterator<Item = &FlowSpan> {
        self.active.values()
    }

    /// Number of open spans.
    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    /// Completed spans retained, in close order.
    pub fn completed(&self) -> &[FlowSpan] {
        &self.completed
    }

    /// All retained spans (completed plus active) sorted by flow id for stable export.
    pub fn sorted_spans(&self) -> Vec<FlowSpan> {
        let mut spans: Vec<FlowSpan> = self
            .completed
            .iter()
            .cloned()
            .chain(self.active.values().cloned())
            .collect();
        spans.sort_by_key(|span| span.flow_id);
        spans
    }

    /// Export retained spans as deterministic NDJSON (one compact object per line).
    ///
    /// # Errors
    ///
    /// Returns a serialization error only if a span cannot be rendered as JSON.
    pub fn export_ndjson(&self) -> Result<String, serde_json::Error> {
        let mut output = String::new();
        for span in self.sorted_spans() {
            output.push_str(&serde_json::to_string(&span)?);
            output.push('\n');
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        steps: Vec<Step>,
        expected_spans: Vec<FlowSpan>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case")]
    enum Step {
        Open {
            flow_id: u64,
            at_ms: u64,
            metadata: Box<SpanMetadata>,
        },
        Event {
            flow_id: u64,
            at_ms: u64,
            event: SpanEvent,
        },
        Close {
            flow_id: u64,
            at_ms: u64,
            bytes_up: u64,
            bytes_down: u64,
            reason: String,
        },
    }

    #[test]
    fn span_fixture_exports_deterministically_as_ndjson() {
        let raw = include_str!("../../../tests/fixtures/events/spans.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture parses");
        let mut recorder = SpanRecorder::new(8);
        for step in fixture.steps {
            match step {
                Step::Open {
                    flow_id,
                    at_ms,
                    metadata,
                } => recorder.open(flow_id, *metadata, at_ms).expect("opens"),
                Step::Event {
                    flow_id,
                    at_ms,
                    event,
                } => recorder.event(flow_id, at_ms, event).expect("events"),
                Step::Close {
                    flow_id,
                    at_ms,
                    bytes_up,
                    bytes_down,
                    reason,
                } => recorder
                    .close(flow_id, at_ms, bytes_up, bytes_down, reason)
                    .expect("closes"),
            }
        }
        assert_eq!(recorder.active_len(), 0);
        assert_eq!(recorder.sorted_spans(), fixture.expected_spans);
        let exported = recorder.export_ndjson().expect("exports");
        let lines: Vec<serde_json::Value> = exported
            .lines()
            .map(|line| serde_json::from_str(line).expect("line JSON"))
            .collect();
        assert_eq!(lines.len(), fixture.expected_spans.len());
        assert_eq!(lines[0]["flow_id"], 1);
        assert_eq!(lines[1]["flow_id"], 2);
        assert!(
            !exported.contains("secret"),
            "spans contain no credentials or payload"
        );
        let rendered = recorder.export_ndjson().expect("exports");
        assert_eq!(rendered, exported, "export is byte-identical across runs");
    }

    #[test]
    fn invalid_span_operations_are_refused_and_bounded() {
        let mut recorder = SpanRecorder::new(1);
        recorder
            .open(1, SpanMetadata::default(), 10)
            .expect("opens");
        assert_eq!(
            recorder.open(1, SpanMetadata::default(), 11),
            Err(SpanError::Duplicate(1))
        );
        assert_eq!(
            recorder.event(9, 12, SpanEvent::Note { label: "x".into() }),
            Err(SpanError::NotFound(9))
        );
        recorder
            .event(1, 20, SpanEvent::Note { label: "x".into() })
            .expect("event");
        assert_eq!(
            recorder.event(1, 19, SpanEvent::Note { label: "y".into() }),
            Err(SpanError::Timestamp {
                flow_id: 1,
                previous_ms: 20,
                at_ms: 19
            })
        );
        assert_eq!(
            recorder.close(1, 19, 0, 0, "eof"),
            Err(SpanError::Timestamp {
                flow_id: 1,
                previous_ms: 20,
                at_ms: 19
            })
        );
        assert_eq!(recorder.active_len(), 1, "failed close keeps the span open");
        recorder.close(1, 30, 5, 7, "eof").expect("closes");
        recorder
            .open(2, SpanMetadata::default(), 31)
            .expect("opens");
        recorder.close(2, 40, 0, 0, "eof").expect("closes");
        assert_eq!(recorder.completed().len(), 1, "capacity keeps newest");
        assert_eq!(recorder.completed()[0].flow_id, 2);
        let span = &recorder.completed()[0];
        assert_eq!(span.duration_ms(), Some(9));
        assert_eq!(span.total_bytes(), 0);
    }

    #[test]
    fn span_metadata_carries_optional_flow_fields_and_can_update_while_active() {
        use crate::flows::{FlowAppView, FlowAttribution, FlowDecision, FlowIngress};

        let mut recorder = SpanRecorder::new(4);
        let metadata = SpanMetadata {
            transport: Some("tcp".to_string()),
            source: Some("10.0.0.2:40000".to_string()),
            destination: Some("203.0.113.10:443".to_string()),
            ingress: Some(FlowIngress::Tun),
            decision: Some(FlowDecision::Pending),
            attribution: Some(FlowAttribution::Unknown),
            app: Some(FlowAppView {
                name: "Browser".to_string(),
                executable_path: Some(
                    "/Applications/Browser.app/Contents/MacOS/Browser".to_string(),
                ),
                bundle_id: Some("org.example.browser".to_string()),
                pid: Some(42),
            }),
            domain: Some("example.com".to_string()),
            rule: Some(2),
            stage: Some("domain".to_string()),
            ..SpanMetadata::default()
        };
        recorder.open(1, metadata, 10).expect("opens");
        recorder
            .update_metadata(1, |current| {
                current.decision = Some(FlowDecision::Proxy);
                current.outbound = Some("proxy".to_string());
            })
            .expect("updates active span");

        let spans = recorder.sorted_spans();
        assert_eq!(spans[0].metadata.decision, Some(FlowDecision::Proxy));
        assert_eq!(
            spans[0].metadata.app.as_ref().map(|app| app.name.as_str()),
            Some("Browser")
        );
        let rendered = serde_json::to_value(&spans[0]).expect("serializes span");
        assert_eq!(rendered["transport"], "tcp");
        assert_eq!(rendered["source"], "10.0.0.2:40000");
        assert_eq!(rendered["destination"], "203.0.113.10:443");
        assert_eq!(rendered["ingress"], "tun");
        assert_eq!(rendered["decision"], "proxy");
        assert_eq!(rendered["attribution"], "unknown");
        assert_eq!(rendered["domain"], "example.com");
        assert_eq!(rendered["stage"], "domain");
        assert_eq!(rendered["app"]["name"], "Browser");
        assert_eq!(rendered["app"]["pid"], 42);

        assert_eq!(
            recorder.update_metadata(99, |_| {}),
            Err(SpanError::NotFound(99))
        );
    }

    #[test]
    fn add_bytes_accumulates_on_active_spans_and_rejects_unknown() {
        let mut recorder = SpanRecorder::new(2);
        recorder
            .open(1, SpanMetadata::default(), 10)
            .expect("opens");
        recorder.add_bytes(1, 40, 50).expect("adds");
        recorder.add_bytes(1, 2, 3).expect("adds");
        let active = recorder.sorted_spans();
        assert_eq!((active[0].bytes_up, active[0].bytes_down), (42, 53));
        recorder.close(1, 20, 8, 7, "eof").expect("closes");
        let completed = recorder.sorted_spans();
        assert_eq!((completed[0].bytes_up, completed[0].bytes_down), (50, 60));
        assert_eq!(recorder.add_bytes(99, 1, 1), Err(SpanError::NotFound(99)));
    }
}
