//! Atomic router generation swap.
//!
//! A reload compiles a replacement outside any lock; only a successful compile is swapped in.
//! Readers take a cheap `Arc` snapshot and keep using it to completion, so an in-flight flow
//! finishes on the generation it started under and no decision is ever taken against a
//! half-built router.

use std::sync::{Arc, RwLock};

use crate::server::{ServerDecision, ServerQuery, ServerRouter};
use crate::{Decision, Query, RouteTrace, Router};

/// A router that can be replaced at runtime without touching in-flight flows.
pub struct HotRouter {
    current: RwLock<Arc<Router>>,
}

impl std::fmt::Debug for HotRouter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HotRouter")
            .field("generation", &self.generation())
            .field("rules", &self.snapshot().len())
            .finish()
    }
}

impl HotRouter {
    /// Start from a compiled router; its generation is kept as-is.
    pub fn new(router: Router) -> Self {
        Self {
            current: RwLock::new(Arc::new(router)),
        }
    }

    /// Take a snapshot; the returned handle keeps its generation alive for as long as it is
    /// held.
    pub fn snapshot(&self) -> Arc<Router> {
        match self.current.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// The generation currently being handed to new snapshots.
    pub fn generation(&self) -> u64 {
        self.snapshot().generation()
    }

    /// Swap in a compiled router, bumping the generation. Returns the new generation.
    pub fn replace(&self, mut router: Router) -> u64 {
        let mut guard = match self.current.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let next = guard.generation().saturating_add(1);
        router.set_generation(next);
        *guard = Arc::new(router);
        next
    }

    /// Compile a replacement and swap it in only when compilation succeeds.
    ///
    /// # Errors
    ///
    /// Returns the compile error unchanged; the current router and generation stay in place.
    pub fn reload<E>(&self, compile: impl FnOnce() -> Result<Router, E>) -> Result<u64, E> {
        let router = compile()?;
        Ok(self.replace(router))
    }

    /// Decide one flow against a snapshot of the current router.
    pub fn decide(&self, query: &Query<'_>) -> Decision {
        self.snapshot().decide(query)
    }

    /// Trace one flow against a snapshot of the current router.
    pub fn trace(&self, query: &Query<'_>) -> RouteTrace {
        self.snapshot().trace(query)
    }
}

/// A server router that can be replaced at runtime without touching in-flight flows.
pub struct HotServerRouter {
    current: RwLock<Arc<ServerRouter>>,
}

impl std::fmt::Debug for HotServerRouter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HotServerRouter")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl HotServerRouter {
    /// Start from a compiled server router; its generation is kept as-is.
    pub fn new(router: ServerRouter) -> Self {
        Self {
            current: RwLock::new(Arc::new(router)),
        }
    }

    /// Take a snapshot; the returned handle keeps its generation alive for as long as it is
    /// held.
    pub fn snapshot(&self) -> Arc<ServerRouter> {
        match self.current.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// The generation currently being handed to new snapshots.
    pub fn generation(&self) -> u64 {
        self.snapshot().generation()
    }

    /// Swap in a compiled server router, bumping the generation. Returns the new generation.
    pub fn replace(&self, mut router: ServerRouter) -> u64 {
        let mut guard = match self.current.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let next = guard.generation().saturating_add(1);
        router.set_generation(next);
        router.retain_balancer_counters(&guard);
        *guard = Arc::new(router);
        next
    }

    /// Compile a replacement and swap it in only when compilation succeeds.
    ///
    /// # Errors
    ///
    /// Returns the compile error unchanged; the current router and generation stay in place.
    pub fn reload<E>(&self, compile: impl FnOnce() -> Result<ServerRouter, E>) -> Result<u64, E> {
        let router = compile()?;
        Ok(self.replace(router))
    }

    /// Decide one flow against a snapshot of the current server router.
    pub fn decide(&self, query: &ServerQuery<'_>) -> ServerDecision {
        self.snapshot().decide(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Network, Router, Rule, Stage};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn router(direct_suffixes: &[&str], direct_exact: &[&str]) -> Router {
        let mut rules = vec![Rule::new("direct").with_suffixes(direct_suffixes)];
        if !direct_exact.is_empty() {
            rules.push(Rule::new("direct").with_domains(direct_exact));
        }
        Router::compile(&rules, "proxy").expect("compiles")
    }

    #[test]
    fn an_in_flight_snapshot_finishes_on_its_generation() {
        let hot = HotRouter::new(router(&["ir"], &[]));
        let before = hot.snapshot();
        assert_eq!(before.generation(), 1);

        let after = hot.replace(router(&["de"], &[]));
        assert_eq!(after, 2);
        assert_eq!(hot.generation(), 2);

        let query = Query::domain("cdn.example.ir", 443, Network::Tcp);
        // The flow that started on generation 1 still gets generation 1's answer.
        let old_decision = before.decide(&query);
        assert_eq!(old_decision.outbound, "direct");
        assert_eq!(before.trace(&query).generation, 1);

        let fresh = hot.snapshot();
        assert_eq!(fresh.generation(), 2);
        let new_decision = fresh.decide(&query);
        assert_eq!(new_decision.outbound, "proxy");
        assert_eq!(fresh.trace(&query).generation, 2);
    }

    #[test]
    fn a_failed_reload_keeps_the_current_router() {
        let hot = HotRouter::new(router(&["ir"], &[]));
        let result: Result<u64, &'static str> = hot.reload(|| Err("compile failed"));
        assert_eq!(result, Err("compile failed"));
        assert_eq!(hot.generation(), 1);
        let query = Query::domain("cdn.example.ir", 443, Network::Tcp);
        assert_eq!(hot.decide(&query).outbound, "direct");
    }

    #[test]
    fn server_hot_router_swaps_atomically_and_keeps_old_snapshot() {
        let reject =
            ServerRouter::compile(&[], crate::ServerAction::Reject, &[], &[]).expect("compiles");
        let allow = ServerRouter::compile(
            &[],
            crate::ServerAction::Route {
                outbound: "direct".to_string(),
            },
            &[],
            &[],
        )
        .expect("compiles");
        let hot = HotServerRouter::new(reject);
        let before = hot.snapshot();
        assert_eq!(before.generation(), 1);
        let query = ServerQuery {
            user: None,
            inbound: None,
            domain: Some("example.com"),
            ip: None,
            network: Network::Tcp,
        };
        assert_eq!(hot.decide(&query).outcome, crate::ServerOutcome::Reject);
        assert_eq!(hot.replace(allow), 2);
        assert_eq!(before.generation(), 1);
        assert_eq!(before.decide(&query).outcome, crate::ServerOutcome::Reject);
        assert_eq!(
            hot.decide(&query).outcome,
            crate::ServerOutcome::Route {
                outbound: "direct".to_string()
            }
        );
        let failed: Result<u64, &'static str> = hot.reload(|| Err("bad egress"));
        assert_eq!(failed, Err("bad egress"));
        assert_eq!(hot.generation(), 2);
    }

    #[test]
    fn reloading_under_load_never_drops_or_tears_a_decision() {
        let hot = Arc::new(HotRouter::new(router(&["ir"], &[])));
        let decided = Arc::new(AtomicU64::new(0));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let hot = Arc::clone(&hot);
                let decided = Arc::clone(&decided);
                std::thread::spawn(move || {
                    let query = Query::domain("cdn.example.ir", 443, Network::Tcp);
                    for _ in 0..2_000 {
                        let snapshot = hot.snapshot();
                        let decision = snapshot.decide(&query);
                        let expected = if snapshot.generation() % 2 == 1 {
                            "direct"
                        } else {
                            "proxy"
                        };
                        assert_eq!(decision.outbound, expected);
                        decided.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();

        for round in 0..50 {
            let suffixes: &[&str] = if round % 2 == 0 { &["de"] } else { &["ir"] };
            hot.reload(|| -> Result<Router, ()> { Ok(router(suffixes, &[])) })
                .expect("reloads");
        }
        for worker in workers {
            worker.join().expect("worker");
        }
        assert_eq!(decided.load(Ordering::Relaxed), 8_000);
        assert_eq!(hot.generation(), 51);
        let query = Query::domain("cdn.example.ir", 443, Network::Tcp);
        assert_eq!(hot.decide(&query).stage, Stage::Domain);
    }
}
