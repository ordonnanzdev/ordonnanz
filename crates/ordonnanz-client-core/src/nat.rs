//! UDP NAT: one mapping per five-tuple, sharded, with idle expiry.
//!
//! A datagram flow has no connection to close, so the table is the only thing that keeps it
//! alive. Sharding keeps one hot flow from serialising every other flow behind a single lock,
//! and a per-shard capacity bounds memory even when a peer sprays random destinations.
//!
//! Invariants: a live key always returns the same mapping id; a shard never exceeds its
//! capacity; an entry older than the idle window is never returned.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// What identifies one datagram mapping.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NatKey {
    /// Where the datagram came from.
    pub source: SocketAddr,
    /// Where it is going.
    pub destination: SocketAddr,
}

impl NatKey {
    /// Build a key.
    pub fn new(source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            source,
            destination,
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    id: u64,
    last_seen: u64,
}

/// A sharded, bounded datagram mapping table.
#[derive(Debug)]
pub struct UdpNat {
    shards: Vec<Mutex<HashMap<NatKey, Entry>>>,
    next_id: AtomicU64,
    capacity_per_shard: usize,
    idle_ticks: u64,
}

impl UdpNat {
    /// Build a table with `shards` maps of at most `capacity_per_shard` entries each, and an
    /// idle window expressed in the caller's tick unit (seconds, usually).
    pub fn new(shards: usize, capacity_per_shard: usize, idle_ticks: u64) -> Self {
        let shards = shards.max(1);
        Self {
            shards: (0..shards).map(|_| Mutex::new(HashMap::new())).collect(),
            next_id: AtomicU64::new(0),
            capacity_per_shard: capacity_per_shard.max(1),
            idle_ticks: idle_ticks.max(1),
        }
    }

    /// Number of live mappings, summed across shards.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().map(|map| map.len()).unwrap_or(0))
            .sum()
    }

    /// Whether no mapping is live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Look a mapping up, creating it when it is absent or expired.
    ///
    /// When a shard is full the least recently seen entry is evicted, so a scan of one shard
    /// is the worst case, not a scan of the table.
    pub fn lookup_or_create(&self, key: &NatKey, now: u64) -> u64 {
        let index = shard_index(key, self.shards.len());
        let mut shard = match self.shards[index].lock() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if let Some(entry) = shard.get_mut(key) {
            if now.saturating_sub(entry.last_seen) <= self.idle_ticks {
                entry.last_seen = now;
                return entry.id;
            }
            shard.remove(key);
        }

        if shard.len() >= self.capacity_per_shard {
            let oldest = shard
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                shard.remove(&oldest);
            }
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        shard.insert(key.clone(), Entry { id, last_seen: now });
        id
    }

    /// Remove every mapping that has idled past the window. Returns how many were dropped.
    pub fn sweep(&self, now: u64) -> usize {
        let mut removed = 0;
        for shard in &self.shards {
            let mut shard = match shard.lock() {
                Ok(shard) => shard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let before = shard.len();
            shard.retain(|_, entry| now.saturating_sub(entry.last_seen) <= self.idle_ticks);
            removed += before - shard.len();
        }
        removed
    }

    /// Remove one mapping, returning the id it had.
    pub fn remove(&self, key: &NatKey) -> Option<u64> {
        let index = shard_index(key, self.shards.len());
        let mut shard = match self.shards[index].lock() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.remove(key).map(|entry| entry.id)
    }
}

fn shard_index(key: &NatKey, shards: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    (hasher.finish() as usize) % shards
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> NatKey {
        NatKey::new(
            format!("10.0.0.2:{port}").parse().expect("fixture address"),
            "198.51.100.53:53".parse().expect("fixture address"),
        )
    }

    #[test]
    fn a_live_mapping_keeps_its_id_and_refreshes() {
        let nat = UdpNat::new(8, 16, 60);
        let id = nat.lookup_or_create(&key(1), 100);
        assert_eq!(nat.lookup_or_create(&key(1), 150), id);
        assert_eq!(nat.len(), 1);
    }

    #[test]
    fn an_entry_past_the_idle_window_is_replaced() {
        let nat = UdpNat::new(8, 16, 60);
        let first = nat.lookup_or_create(&key(1), 100);
        let second = nat.lookup_or_create(&key(1), 200);
        assert_ne!(first, second);
        assert_eq!(nat.len(), 1);
    }

    #[test]
    fn a_sweep_drops_only_expired_entries() {
        let nat = UdpNat::new(8, 16, 60);
        nat.lookup_or_create(&key(1), 100);
        nat.lookup_or_create(&key(2), 180);

        assert_eq!(nat.sweep(200), 1);
        assert_eq!(nat.len(), 1);
    }

    #[test]
    fn a_shard_never_exceeds_its_capacity() {
        let nat = UdpNat::new(1, 4, 60);
        for port in 0..100_u16 {
            nat.lookup_or_create(&key(port), 100 + u64::from(port));
        }
        assert!(nat.len() <= 4, "table grew to {}", nat.len());
    }

    #[test]
    fn removal_is_idempotent() {
        let nat = UdpNat::new(4, 4, 60);
        let id = nat.lookup_or_create(&key(1), 10);
        assert_eq!(nat.remove(&key(1)), Some(id));
        assert_eq!(nat.remove(&key(1)), None);
        assert!(nat.is_empty());
    }
}
