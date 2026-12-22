//! The flow table: one entry per 5-tuple, bounded by capacity.
//!
//! A flow is the unit the engine schedules and accounts for. The table owns the mapping from
//! a 5-tuple to a stable [`FlowId`], so a reload or an accounting record can refer to one
//! flow rather than to a socket.
//!
//! Invariants: the table never exceeds its capacity; eviction is oldest-inserted first; a
//! key that is present always maps to the same id until it is evicted or removed; the
//! eviction queue is compacted so churn cannot grow it without bound.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use ordonnanz_core::FlowId;

/// Transport a flow uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// A stream flow.
    Tcp,
    /// A datagram flow.
    Udp,
}

/// The five values that identify a flow. The inbound is implied by the table's owner.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Stream or datagram.
    pub transport: Transport,
    /// Where the packet came from.
    pub source: SocketAddr,
    /// Where it is going.
    pub destination: SocketAddr,
}

impl FlowKey {
    /// Build a key.
    pub fn new(transport: Transport, source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            transport,
            source,
            destination,
        }
    }
}

/// What the table knows about one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    /// Stable identifier.
    pub id: FlowId,
    /// The five-tuple.
    pub key: FlowKey,
}

#[derive(Debug)]
struct Entry {
    id: FlowId,
    key: FlowKey,
}

/// A bounded map from five-tuple to flow id.
#[derive(Debug)]
pub struct FlowTable {
    capacity: usize,
    entries: HashMap<FlowKey, Entry>,
    order: VecDeque<FlowKey>,
    next_id: u64,
}

impl FlowTable {
    /// Build a table. A capacity of zero is treated as one, because a data plane with no
    /// flows is not a useful configuration.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_id: 0,
        }
    }

    /// Number of live flows.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The configured capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of keys waiting in the eviction queue, for tests that prove compaction.
    pub fn queued(&self) -> usize {
        self.order.len()
    }

    /// Look a flow up, inserting it and evicting the oldest when the table is full.
    pub fn get_or_insert(&mut self, key: FlowKey) -> Flow {
        if let Some(entry) = self.entries.get(&key) {
            return Flow {
                id: entry.id,
                key: entry.key.clone(),
            };
        }

        while self.entries.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }

        let id = FlowId::from_raw(self.next_id);
        self.next_id += 1;
        self.entries.insert(
            key.clone(),
            Entry {
                id,
                key: key.clone(),
            },
        );
        self.order.push_back(key.clone());
        self.compact();

        Flow { id, key }
    }

    /// Remove a flow, returning the id it had.
    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowId> {
        self.entries.remove(key).map(|entry| entry.id)
    }

    /// Look up without inserting.
    pub fn get(&self, key: &FlowKey) -> Option<FlowId> {
        self.entries.get(key).map(|entry| entry.id)
    }

    /// Stale keys are left in the queue by removal; rebuild it when it is twice capacity.
    fn compact(&mut self) {
        if self.order.len() <= self.capacity * 2 {
            return;
        }
        self.order.retain(|key| self.entries.contains_key(key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> FlowKey {
        FlowKey::new(
            Transport::Tcp,
            format!("10.0.0.2:{port}").parse().expect("fixture address"),
            "198.51.100.1:443".parse().expect("fixture address"),
        )
    }

    #[test]
    fn a_key_maps_to_one_stable_id() {
        let mut table = FlowTable::new(16);
        let first = table.get_or_insert(key(1000));
        let second = table.get_or_insert(key(1000));
        assert_eq!(first.id, second.id);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn the_table_never_exceeds_its_capacity() {
        let mut table = FlowTable::new(100);
        for port in 0..10_000_u16 {
            table.get_or_insert(key(port));
            assert!(table.len() <= 100);
        }
        assert_eq!(table.len(), 100);
        assert_eq!(table.queued(), 100);
    }

    #[test]
    fn eviction_removes_the_oldest_flow_first() {
        let mut table = FlowTable::new(2);
        table.get_or_insert(key(1));
        table.get_or_insert(key(2));
        table.get_or_insert(key(3));

        assert!(table.get(&key(1)).is_none());
        assert!(table.get(&key(2)).is_some());
        assert!(table.get(&key(3)).is_some());
    }

    #[test]
    fn removal_frees_a_slot_and_is_idempotent() {
        let mut table = FlowTable::new(2);
        let flow = table.get_or_insert(key(1));
        assert_eq!(table.remove(&key(1)), Some(flow.id));
        assert_eq!(table.remove(&key(1)), None);
        assert!(table.is_empty());
    }

    #[test]
    fn the_queue_is_compacted_under_churn() {
        let mut table = FlowTable::new(10);
        for port in 0..1_000_u16 {
            table.get_or_insert(key(port));
            table.remove(&key(port));
        }
        assert!(table.queued() <= 20, "queue grew to {}", table.queued());
        assert!(table.is_empty());
    }

    #[test]
    fn ids_are_never_reused_across_eviction() {
        let mut table = FlowTable::new(1);
        let first = table.get_or_insert(key(1));
        let second = table.get_or_insert(key(2));
        assert_ne!(first.id, second.id);
    }

    #[test]
    fn a_zero_capacity_table_still_holds_one_flow() {
        let mut table = FlowTable::new(0);
        assert_eq!(table.capacity(), 1);
        table.get_or_insert(key(1));
        assert_eq!(table.len(), 1);
    }
}
