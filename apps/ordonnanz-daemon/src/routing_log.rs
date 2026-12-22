//! Bounded routing and connection log store shared by the control API and data plane.
//!
//! Invariants: the store retains at most its configured capacity (oldest entries are
//! evicted first); every entry carries a timestamp, level, category and redacted message;
//! credentials, payload bytes and request bodies never enter this log; recording never
//! blocks on disk or holds the control state mutex.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::RoutingLogEntry;
use ordonnanz_observe::redaction::redact;

/// Maximum routing log entries retained in memory and persisted with daemon state.
pub(crate) const MAX_ROUTING_LOG_ENTRIES: usize = 2048;

/// Callback used by data-plane components to append one routing log line.
///
/// The arguments are `(level, category, message)`; the store stamps the time and bounds it.
pub(crate) type RoutingLogSink = Arc<dyn Fn(&str, &str, String) + Send + Sync>;

/// Shared bounded store of routing log entries.
pub(crate) struct RoutingLogStore {
    capacity: usize,
    entries: Mutex<VecDeque<RoutingLogEntry>>,
}

impl RoutingLogStore {
    /// Create an empty store retaining at most `capacity` entries.
    #[cfg(test)]
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: Mutex::new(VecDeque::new()),
        }
    }

    /// Restore a store from persisted entries, dropping the oldest beyond capacity.
    pub(crate) fn from_entries(capacity: usize, entries: Vec<RoutingLogEntry>) -> Self {
        let capacity = capacity.max(1);
        let mut queue: VecDeque<RoutingLogEntry> = entries.into();
        while queue.len() > capacity {
            queue.pop_front();
        }
        Self {
            capacity,
            entries: Mutex::new(queue),
        }
    }

    /// Retained entries starting at index `since`, oldest first.
    pub(crate) fn entries(&self, since: Option<usize>) -> Vec<RoutingLogEntry> {
        let guard = self.lock();
        let start = since.unwrap_or(0).min(guard.len());
        guard.iter().skip(start).cloned().collect()
    }

    /// Clone every retained entry for persistence.
    pub(crate) fn snapshot(&self) -> Vec<RoutingLogEntry> {
        self.entries(None)
    }

    /// Drop every retained entry, for example when a new session starts.
    pub(crate) fn clear(&self) {
        self.lock().clear();
    }

    /// Append one redacted entry, evicting the oldest when at capacity.
    pub(crate) fn record(&self, level: &str, category: &str, message: impl Into<String>) {
        let message = redact(&message.into());
        let entry = RoutingLogEntry {
            at: now_seconds(),
            level: level.to_string(),
            category: category.to_string(),
            message,
        };
        let mut guard = self.lock();
        guard.push_back(entry);
        while guard.len() > self.capacity {
            guard.pop_front();
        }
    }

    /// Build a callback that records into this store.
    pub(crate) fn sink(self: &Arc<Self>) -> RoutingLogSink {
        let store = Arc::clone(self);
        Arc::new(move |level, category, message| {
            store.record(level, category, message);
        })
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<RoutingLogEntry>> {
        match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_bounded_redacted_entries_and_honors_since() {
        let store = Arc::new(RoutingLogStore::new(2));
        let sink = store.sink();
        sink(
            "info",
            "inbound",
            "inbound connection from 127.0.0.1:1".to_string(),
        );
        sink(
            "error",
            "outbound",
            "dial failed with password=super-secret".to_string(),
        );
        sink("debug", "dns", "exchanged A example.com".to_string());
        let entries = store.entries(None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].category, "outbound");
        assert_eq!(entries[1].category, "dns");
        assert!(!entries[0].message.contains("super-secret"));
        assert_eq!(store.entries(Some(1)).len(), 1);
        assert_eq!(store.entries(Some(99)).len(), 0);
        store.clear();
        assert!(store.entries(None).is_empty());
    }

    #[test]
    fn persisted_entries_are_capped_on_restore() {
        let entries: Vec<RoutingLogEntry> = (0..3)
            .map(|index| RoutingLogEntry {
                at: index,
                level: "info".to_string(),
                category: "router".to_string(),
                message: format!("entry {index}"),
            })
            .collect();
        let store = RoutingLogStore::from_entries(2, entries);
        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].message, "entry 1");
        assert_eq!(snapshot[1].message, "entry 2");
    }
}
