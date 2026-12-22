//! Runtime evidence belongs to a configured outbound and its session-local clones.
//! Serialization preserves the policy, while a new worker starts without observations.

use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Key-exchange enforcement and session-local authenticated transport evidence.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundPostQuantum {
    /// Require a verified hybrid exchange for this outbound.
    pub require_hybrid_key_exchange: bool,
    #[serde(skip)]
    confirmed: Arc<AtomicBool>,
}

impl OutboundPostQuantum {
    /// Initialize a policy without evidence from a previous connection.
    pub fn new(require_hybrid_key_exchange: bool) -> Self {
        Self {
            require_hybrid_key_exchange,
            ..Self::default()
        }
    }

    /// Whether there is no explicit policy to carry in a worker handoff.
    pub fn is_default(&self) -> bool {
        !self.require_hybrid_key_exchange
    }

    /// Whether this connector established its configured outbound transport.
    pub fn confirmed(&self) -> bool {
        self.confirmed.load(Ordering::Acquire)
    }

    pub(crate) fn confirm(&self) {
        self.confirmed.store(true, Ordering::Release);
    }
}

impl PartialEq for OutboundPostQuantum {
    fn eq(&self, other: &Self) -> bool {
        self.require_hybrid_key_exchange == other.require_hybrid_key_exchange
    }
}

impl Eq for OutboundPostQuantum {}
