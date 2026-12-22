//! Monitoring events and counters for the client core.
//!
//! Invariants: events are append-only, numbered and monotonic in time; every record carries
//! the active profile revision so a GUI can rebuild history without holding state; records
//! contain no key material, credential or packet payload; counters are one consistent
//! snapshot derived from the same records.

use std::collections::{BTreeMap, VecDeque};

pub mod flows;
pub mod metrics;
pub mod redaction;
pub mod spans;

pub use flows::{FlowAppView, FlowAttribution, FlowDecision, FlowIngress, FlowState};
pub use metrics::{
    MetricError, MetricKind, MetricSample, MetricsRegistry, PROMETHEUS_CONTENT_TYPE,
};
pub use redaction::{Finding, FindingKind, redact, redact_line, scan};
pub use spans::{FlowSpan, SpanError, SpanEvent, SpanMetadata, SpanRecorder, TimedSpanEvent};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One monitoring event, tagged by `ev`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "ev")]
pub enum Event {
    /// A probe against an outbound finished.
    #[serde(rename = "outbound.latency")]
    OutboundLatency {
        /// Outbound tag.
        tag: String,
        /// Round-trip time in milliseconds.
        ms: u32,
        /// Probe target URL.
        url: String,
        /// Whether the probe succeeded.
        ok: bool,
    },
    /// A connection opened through an outbound.
    #[serde(rename = "conn.open")]
    ConnOpen {
        /// Connection identifier.
        id: String,
        /// Outbound tag.
        outbound: String,
        /// Routing rule that selected the outbound.
        rule: String,
        /// Destination host.
        host: String,
        /// Process name, when attributable.
        #[serde(skip_serializing_if = "Option::is_none")]
        process: Option<String>,
        /// Process id, when attributable.
        #[serde(skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    /// A connection closed and its traffic was accounted.
    #[serde(rename = "conn.close")]
    ConnClose {
        /// Connection identifier.
        id: String,
        /// Bytes uploaded.
        up: u64,
        /// Bytes downloaded.
        down: u64,
        /// Duration in milliseconds.
        dur_ms: u64,
    },
    /// A routing rule matched.
    #[serde(rename = "rule.hit")]
    RuleHit {
        /// Rule identifier.
        rule: String,
        /// Hits in this report.
        count: u64,
    },
    /// A DNS question was answered.
    #[serde(rename = "dns.query")]
    DnsQuery {
        /// Queried name.
        qname: String,
        /// Resolver tag.
        server: String,
        /// Time in milliseconds.
        ms: u32,
        /// Whether the answer came from cache.
        cached: bool,
    },
    /// The tunnel state machine changed state.
    #[serde(rename = "state")]
    State {
        /// Previous state.
        from: String,
        /// New state.
        to: String,
        /// Why the transition happened.
        reason: String,
    },
    /// A daemon control or lifecycle event mirrored for monitoring.
    #[serde(rename = "daemon")]
    Daemon {
        /// Stable event kind, for example down, settings or subscription.
        kind: String,
        /// Short redacted event detail.
        detail: String,
    },
}

/// One record in the monitoring stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventRecord {
    /// Sequence number, starting at 1 and never reused.
    pub seq: u64,
    /// RFC 3339 timestamp; records must share one UTC offset so string order is time order.
    pub t: String,
    /// Active profile revision when the record was produced.
    pub revision: u64,
    /// The event itself, flattened into the same JSON object.
    #[serde(flatten)]
    pub event: Event,
}

/// Why the log refused a record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EventError {
    /// A record arrived with a timestamp earlier than the previous one.
    #[error("event timestamp {next} is earlier than the previous record's {previous}")]
    OutOfOrder {
        /// Previous accepted timestamp.
        previous: String,
        /// Rejected timestamp.
        next: String,
    },
}

/// Counters read as one consistent snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CounterSnapshot {
    /// Total records ever appended.
    pub events: u64,
    /// Connections opened.
    pub connections_opened: u64,
    /// Connections closed.
    pub connections_closed: u64,
    /// Connections currently open.
    pub connections_open: i64,
    /// Bytes uploaded on closed connections.
    pub bytes_up: u64,
    /// Bytes downloaded on closed connections.
    pub bytes_down: u64,
    /// Hits per rule.
    pub rule_hits: BTreeMap<String, u64>,
    /// DNS queries observed.
    pub dns_queries: u64,
    /// DNS queries answered from cache.
    pub dns_cached: u64,
    /// State machine transitions.
    pub state_changes: u64,
    /// Daemon control/lifecycle events mirrored into the monitoring log.
    #[serde(default)]
    pub daemon_events: u64,
    /// Outbound probes finished.
    pub outbound_probes: u64,
    /// Outbound probes that failed.
    pub outbound_probes_failed: u64,
    /// Last sequence number appended, `0` when empty.
    pub last_seq: u64,
}

/// An append-only, bounded event log with derived counters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLog {
    capacity: usize,
    records: VecDeque<EventRecord>,
    last_time: Option<String>,
    next_seq: u64,
    counters: CounterSnapshot,
}

impl EventLog {
    /// Create a log that retains at most `capacity` records (`0` is treated as `1`).
    /// Counters stay cumulative even after old records are evicted.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            records: VecDeque::new(),
            last_time: None,
            next_seq: 1,
            counters: CounterSnapshot::default(),
        }
    }

    /// Append one record, assigning the next sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`EventError::OutOfOrder`] when `timestamp` is earlier than the last accepted
    /// timestamp.
    pub fn record(
        &mut self,
        timestamp: impl Into<String>,
        revision: u64,
        event: Event,
    ) -> Result<u64, EventError> {
        let timestamp = timestamp.into();
        if let Some(previous) = &self.last_time {
            if timestamp < *previous {
                return Err(EventError::OutOfOrder {
                    previous: previous.clone(),
                    next: timestamp,
                });
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.apply(&event);
        self.counters.events += 1;
        self.counters.last_seq = seq;
        self.records.push_back(EventRecord {
            seq,
            t: timestamp.clone(),
            revision,
            event,
        });
        while self.records.len() > self.capacity {
            self.records.pop_front();
        }
        self.last_time = Some(timestamp);
        Ok(seq)
    }

    /// Records still retained, oldest first.
    pub fn events(&self) -> impl Iterator<Item = &EventRecord> {
        self.records.iter()
    }

    /// Records retained with a sequence number greater than `seq`.
    pub fn since(&self, seq: u64) -> Vec<&EventRecord> {
        self.records
            .iter()
            .filter(|record| record.seq > seq)
            .collect()
    }

    /// The retained record count.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no records are retained.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// A consistent snapshot of the cumulative counters.
    pub fn snapshot(&self) -> CounterSnapshot {
        self.counters.clone()
    }

    fn apply(&mut self, event: &Event) {
        match event {
            Event::OutboundLatency { ok, .. } => {
                self.counters.outbound_probes += 1;
                if !ok {
                    self.counters.outbound_probes_failed += 1;
                }
            }
            Event::ConnOpen { .. } => {
                self.counters.connections_opened += 1;
                self.counters.connections_open += 1;
            }
            Event::ConnClose { up, down, .. } => {
                self.counters.connections_closed += 1;
                self.counters.connections_open -= 1;
                self.counters.bytes_up += up;
                self.counters.bytes_down += down;
            }
            Event::RuleHit { rule, count } => {
                *self.counters.rule_hits.entry(rule.clone()).or_insert(0) += count;
            }
            Event::DnsQuery { cached, .. } => {
                self.counters.dns_queries += 1;
                if *cached {
                    self.counters.dns_cached += 1;
                }
            }
            Event::State { .. } => {
                self.counters.state_changes += 1;
            }
            Event::Daemon { .. } => {
                self.counters.daemon_events += 1;
            }
        }
    }
}

/// The generated JSON Schema for [`EventRecord`] (draft 2020-12).
pub fn event_schema() -> schemars::Schema {
    schemars::schema_for!(EventRecord)
}

/// The generated JSON Schema, pretty-printed with a trailing newline for stable diffs.
///
/// # Errors
///
/// Returns a serialization error only if the generated schema cannot be rendered as JSON.
pub fn event_schema_json() -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(&event_schema())?;
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_lines() -> Vec<serde_json::Value> {
        let path = format!(
            "{}/../../tests/fixtures/events/stream.jsonl",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw =
            std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        raw.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("line is JSON"))
            .collect()
    }

    #[test]
    fn the_event_fixture_round_trips_and_counters_match() {
        let lines = fixture_lines();
        assert_eq!(lines.len(), 6);
        let mut log = EventLog::new(16);
        let mut parsed_records = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let record: EventRecord = serde_json::from_value(line.clone()).expect("record parses");
            assert_eq!(record.seq, index as u64 + 1);
            let reserialized = serde_json::to_value(&record).expect("serializes");
            assert_eq!(&reserialized, line, "record {} round-trips", record.seq);
            let seq = log
                .record(record.t.clone(), record.revision, record.event.clone())
                .expect("accepted in order");
            assert_eq!(seq, record.seq);
            parsed_records.push(record);
        }

        let snapshot = log.snapshot();
        assert_eq!(snapshot.events, 6);
        assert_eq!(snapshot.connections_opened, 1);
        assert_eq!(snapshot.connections_closed, 1);
        assert_eq!(snapshot.connections_open, 0);
        assert_eq!(snapshot.bytes_up, 18_342);
        assert_eq!(snapshot.bytes_down, 918_233);
        assert_eq!(snapshot.rule_hits.get("rule-7f3a"), Some(&1));
        assert_eq!(snapshot.dns_queries, 1);
        assert_eq!(snapshot.dns_cached, 0);
        assert_eq!(snapshot.state_changes, 1);
        assert_eq!(snapshot.outbound_probes, 1);
        assert_eq!(snapshot.outbound_probes_failed, 0);
        assert_eq!(snapshot.last_seq, 6);

        assert_eq!(log.since(3).len(), 3);
        assert_eq!(log.since(6).len(), 0);
        assert_eq!(parsed_records[5].revision, 13);
        assert!(matches!(parsed_records[5].event, Event::State { .. }));
    }

    #[test]
    fn a_bounded_log_keeps_counters_and_rejects_time_travel() {
        let mut log = EventLog::new(2);
        let open = Event::ConnOpen {
            id: "c-1".to_string(),
            outbound: "proxy".to_string(),
            rule: "r1".to_string(),
            host: "example.com".to_string(),
            process: None,
            pid: None,
        };
        let close = Event::ConnClose {
            id: "c-1".to_string(),
            up: 10,
            down: 20,
            dur_ms: 5,
        };
        let probe = Event::OutboundLatency {
            tag: "proxy".to_string(),
            ms: 12,
            url: "http://cp.cloudflare.com/".to_string(),
            ok: false,
        };
        assert_eq!(
            log.record("2026-12-14T10:00:00+00:00", 1, open)
                .expect("seq"),
            1
        );
        assert_eq!(
            log.record("2026-12-14T10:00:01+00:00", 1, close)
                .expect("seq"),
            2
        );
        assert_eq!(
            log.record("2026-12-14T10:00:02+00:00", 1, probe)
                .expect("seq"),
            3
        );

        assert_eq!(log.len(), 2);
        let retained: Vec<u64> = log.events().map(|record| record.seq).collect();
        assert_eq!(retained, vec![2, 3]);
        assert_eq!(log.since(1).len(), 2);
        let snapshot = log.snapshot();
        assert_eq!(snapshot.events, 3);
        assert_eq!(snapshot.bytes_up, 10);
        assert_eq!(snapshot.bytes_down, 20);
        assert_eq!(snapshot.connections_opened, 1);
        assert_eq!(snapshot.connections_closed, 1);
        assert_eq!(snapshot.connections_open, 0);
        assert_eq!(snapshot.outbound_probes, 1);
        assert_eq!(snapshot.outbound_probes_failed, 1);

        let error = log
            .record(
                "2026-12-14T09:59:59+00:00",
                1,
                Event::DnsQuery {
                    qname: "example.com".to_string(),
                    server: "remote".to_string(),
                    ms: 1,
                    cached: true,
                },
            )
            .expect_err("earlier timestamp is refused");
        assert_eq!(
            error,
            EventError::OutOfOrder {
                previous: "2026-12-14T10:00:02+00:00".to_string(),
                next: "2026-12-14T09:59:59+00:00".to_string(),
            }
        );
        // A rejected record changes neither retention nor counters.
        assert_eq!(log.len(), 2);
        assert_eq!(log.snapshot().events, 3);

        // Cached DNS queries are counted separately; a zero capacity keeps at least one.
        let mut tiny = EventLog::new(0);
        tiny.record(
            "2026-12-14T10:00:00+00:00",
            2,
            Event::DnsQuery {
                qname: "example.com".to_string(),
                server: "remote".to_string(),
                ms: 1,
                cached: true,
            },
        )
        .expect("records");
        assert_eq!(tiny.len(), 1);
        assert_eq!(tiny.snapshot().dns_queries, 1);
        assert_eq!(tiny.snapshot().dns_cached, 1);
    }

    #[test]
    fn daemon_events_round_trip_and_count() {
        let mut log = EventLog::new(4);
        let seq = log
            .record(
                "2026-12-16T10:00:00+00:00",
                3,
                Event::Daemon {
                    kind: "settings".to_string(),
                    detail: "updated".to_string(),
                },
            )
            .expect("records");
        assert_eq!(seq, 1);
        assert_eq!(log.snapshot().events, 1);
        assert_eq!(log.snapshot().daemon_events, 1);
        let record = log.events().next().expect("record");
        let value = serde_json::to_value(record).expect("json");
        assert_eq!(value["ev"], "daemon");
        assert_eq!(value["kind"], "settings");
        assert_eq!(value["detail"], "updated");
    }

    #[test]
    fn the_event_schema_lists_every_variant() {
        let rendered = event_schema_json().expect("renders");
        let schema: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        let text = schema.to_string();
        for name in [
            "outbound.latency",
            "conn.open",
            "conn.close",
            "rule.hit",
            "dns.query",
            "state",
            "daemon",
        ] {
            assert!(text.contains(name), "schema mentions {name}");
        }
        assert!(text.contains("revision"));
        assert!(text.contains("seq"));
    }
}
