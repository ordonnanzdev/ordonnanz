//! Runtime snapshots: one pointer swap replaces routing and DNS while flows keep running.
//!
//! Invariants: a flow that took a snapshot keeps that snapshot's router and DNS pipeline to
//! completion; a reload compiles outside every lock and swaps only on success; the
//! generation on the snapshot is the router's generation, so a decision and its trace name
//! the same build.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};

use std::collections::BTreeMap;

use crate::connector::OutboundConfig;
use crate::observatory::ProbeRunner;
use ordonnanz_dns::{
    DnsError, Pipeline, Question, Resolution, RouteDisposition, Server, Upstream, UpstreamAnswer,
};
use ordonnanz_route::balancer::{Balancer, Outcome};
use ordonnanz_route::{Decision, Network, Query, RouteTrace, Router};

/// Last decision made for a real connection through a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BalancerActivity {
    /// A configured group member was selected.
    Member(String),
    /// The configured backup outbound was selected.
    Fallback(String),
    /// No eligible member or backup was available.
    Unavailable,
}

struct RoutedDnsUpstream<'a> {
    upstream: &'a dyn Upstream,
    generation: u64,
}

impl Upstream for RoutedDnsUpstream<'_> {
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
        self.upstream
            .query_at_generation(server, question, self.generation)
    }

    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.upstream.bootstrap(host)
    }
}

/// One immutable runtime configuration.
pub struct RuntimeSnapshot {
    generation: u64,
    router: Arc<Router>,
    dns: Arc<Pipeline>,
    outbounds: Arc<BTreeMap<String, OutboundConfig>>,
    pinned_outbounds: Option<Arc<BTreeMap<String, OutboundConfig>>>,
    balancers: Arc<BTreeMap<String, Balancer>>,
    observatory: Option<Arc<ProbeRunner>>,
    balancer_activity: Mutex<BTreeMap<String, BalancerActivity>>,
}

impl fmt::Debug for RuntimeSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeSnapshot")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl RuntimeSnapshot {
    /// The snapshot's generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The compiled router for this generation.
    pub fn router(&self) -> &Arc<Router> {
        &self.router
    }

    /// Look up the connector identified by a decision from this same snapshot.
    pub fn outbound(&self, tag: &str) -> Option<&OutboundConfig> {
        self.pinned_outbounds
            .as_ref()
            .unwrap_or(&self.outbounds)
            .get(tag)
    }

    /// Whether this snapshot uses a prepared tunnel transport table.
    pub fn has_pinned_outbounds(&self) -> bool {
        self.pinned_outbounds.is_some()
    }

    /// Iterate over the named connectors belonging to this snapshot.
    pub fn outbounds(&self) -> impl ExactSizeIterator<Item = (&str, &OutboundConfig)> {
        self.outbounds
            .iter()
            .map(|(tag, config)| (tag.as_str(), config))
    }

    /// The number of named connectors available for route decisions.
    pub fn outbound_count(&self) -> usize {
        self.outbounds.len()
    }

    /// Whether this policy has any outbound groups.
    pub fn has_balancers(&self) -> bool {
        !self.balancers.is_empty()
    }

    /// Iterate over groups in this policy without updating their selection cursors.
    pub fn balancers(&self) -> impl ExactSizeIterator<Item = (&str, &Balancer)> {
        self.balancers
            .iter()
            .map(|(tag, group)| (tag.as_str(), group))
    }

    /// Select from a named group using live observations when configured.
    /// Returns no decision when the tag names a concrete outbound instead of a group.
    pub fn select_balancer(&self, tag: &str) -> Option<Outcome<'_>> {
        let balancer = self.balancers.get(tag)?;
        Some(match &self.observatory {
            Some(observer) => observer.select(balancer),
            None => balancer.select(None),
        })
    }

    /// Select a member for an actual connection and publish the decision.
    pub fn choose_balancer(&self, tag: &str) -> Option<Outcome<'_>> {
        let outcome = self.select_balancer(tag)?;
        let activity = match outcome {
            Outcome::Member(member) => BalancerActivity::Member(member.to_string()),
            Outcome::Fallback(member) => BalancerActivity::Fallback(member.to_string()),
            Outcome::Unavailable => BalancerActivity::Unavailable,
        };
        self.record_balancer_activity(tag, activity);
        Some(outcome)
    }

    /// Publish the final member after a per-flow selection within this group.
    pub fn record_balancer_activity(&self, tag: &str, activity: BalancerActivity) {
        self.balancer_activity
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(tag.to_string(), activity);
    }

    /// Read the last real decisions without running selection or changing group state.
    pub fn balancer_activity(&self) -> BTreeMap<String, BalancerActivity> {
        self.balancer_activity
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Return the observer owned by this profile, when configured.
    pub fn observatory(&self) -> Option<&Arc<ProbeRunner>> {
        self.observatory.as_ref()
    }

    /// Whether all requested connectors can keep using the current session's endpoints.
    /// Socket marks belong to the live platform session and do not affect this comparison.
    pub fn can_reuse_outbounds(&self, outbounds: &BTreeMap<String, OutboundConfig>) -> bool {
        outbounds.iter().all(|(tag, requested)| {
            self.outbounds.get(tag).is_some_and(|current| {
                let mut requested = requested.clone();
                requested.set_mark(current.mark());
                &requested == current
            })
        })
    }

    /// Decide a flow with this snapshot's router, counting the hit.
    pub fn route(&self, query: &Query<'_>) -> Decision {
        self.router.decide(query)
    }

    /// Trace a flow with this snapshot's router without changing counters.
    pub fn trace(&self, query: &Query<'_>) -> RouteTrace {
        self.router.trace(query)
    }

    /// Resolve a question with this snapshot's DNS pipeline (including its own cache).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] from the pipeline.
    pub fn resolve_dns(
        &self,
        question: &Question,
        upstream: &dyn Upstream,
        now: u64,
    ) -> Result<Resolution, DnsError> {
        self.dns.resolve_with_route(question, upstream, now, None)
    }

    /// Access the DNS pipeline belonging to this routing generation.
    pub fn dns_pipeline(&self) -> &Pipeline {
        &self.dns
    }

    /// Return the route target for DNS without selecting an outbound or counting a hit.
    pub fn dns_route_outbound(&self, name: &str) -> String {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.router
            .trace(&Query::domain(&name, 443, Network::Tcp))
            .decision
            .outbound
    }

    /// Classify a DNS name by the route its destination follows without counting a rule hit.
    pub fn dns_route_disposition(&self, name: &str) -> RouteDisposition {
        let outbound = self.dns_route_outbound(name);
        if outbound == "direct" {
            RouteDisposition::Direct
        } else if outbound == "reject" {
            RouteDisposition::Blocked
        } else {
            RouteDisposition::Proxy
        }
    }

    /// Resolve a question using the snapshot's routing decision for the queried domain:
    /// direct destinations select the local resolver path and tunneled destinations select
    /// the remote path.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] from the pipeline or [`DnsError::Blocked`] for a rejected route.
    pub fn resolve_dns_for_route(
        &self,
        question: &Question,
        upstream: &dyn Upstream,
        now: u64,
    ) -> Result<Resolution, DnsError> {
        let route = self.dns_route_disposition(&question.name);
        let upstream = RoutedDnsUpstream {
            upstream,
            generation: self.generation,
        };
        self.dns
            .resolve_with_route(question, &upstream, now, Some(route))
    }

    /// Number of entries currently cached by this snapshot's DNS pipeline.
    pub fn dns_cache_len(&self) -> usize {
        self.dns.cache_len()
    }

    /// Flush this snapshot's DNS cache, returning how many entries were dropped.
    pub fn flush_dns_cache(&self) -> usize {
        self.dns.flush_cache()
    }

    /// The domain a FakeIP address was allocated for in this snapshot.
    pub fn reverse_dns(&self, ip: IpAddr) -> Option<String> {
        self.dns.reverse_lookup(ip)
    }
}

/// A hot-swappable runtime configuration.
pub struct Runtime {
    changes: tokio::sync::watch::Sender<u64>,
    current: RwLock<Arc<RuntimeSnapshot>>,
}

impl fmt::Debug for Runtime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Runtime")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl Runtime {
    /// Build a runtime whose first snapshot is generation 1 (or the router's generation).
    pub fn new(router: Router, dns: Pipeline) -> Self {
        Self::with_outbounds(router, dns, BTreeMap::new())
    }

    /// Build a runtime with the named connectors belonging to its profile.
    pub fn with_outbounds(
        router: Router,
        dns: Pipeline,
        outbounds: BTreeMap<String, OutboundConfig>,
    ) -> Self {
        Self::with_balancers(router, dns, outbounds, BTreeMap::new())
    }

    /// Build a runtime with outbound connectors and groups from the same profile.
    pub fn with_balancers(
        router: Router,
        dns: Pipeline,
        outbounds: BTreeMap<String, OutboundConfig>,
        balancers: BTreeMap<String, Balancer>,
    ) -> Self {
        Self::with_observatory(router, dns, outbounds, balancers, None)
    }

    /// Build a runtime with the connectors, groups and observer of one profile.
    pub fn with_observatory(
        router: Router,
        dns: Pipeline,
        outbounds: BTreeMap<String, OutboundConfig>,
        balancers: BTreeMap<String, Balancer>,
        observatory: Option<Arc<ProbeRunner>>,
    ) -> Self {
        let generation = router.generation();
        Self {
            changes: tokio::sync::watch::channel(generation).0,
            current: RwLock::new(Arc::new(RuntimeSnapshot {
                generation,
                router: Arc::new(router),
                dns: Arc::new(dns),
                outbounds: Arc::new(outbounds),
                pinned_outbounds: None,
                balancers: Arc::new(balancers),
                observatory,
                balancer_activity: Mutex::default(),
            })),
        }
    }

    /// Bind the initial snapshot to the complete endpoint plan after resolving it.
    /// Returns false if the plan does not cover exactly this profile's transport tags.
    /// Call before starting any route, proxy or probe task for the tunnel.
    pub fn pin_transport_outbounds(
        &self,
        endpoints: &BTreeMap<&str, SocketAddr>,
        mark: Option<u32>,
    ) -> bool {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if current.pinned_outbounds.is_some() || endpoints.len() != current.outbounds.len() {
            return false;
        }
        let mut pinned = BTreeMap::new();
        for (tag, outbound) in current.outbounds.iter() {
            let Some(endpoint) = endpoints.get(tag.as_str()) else {
                return false;
            };
            let mut outbound = outbound.clone();
            outbound.pin_server(*endpoint);
            outbound.set_mark(mark);
            pinned.insert(tag.clone(), outbound);
        }
        *current = Arc::new(RuntimeSnapshot {
            generation: current.generation,
            router: Arc::clone(&current.router),
            dns: Arc::clone(&current.dns),
            outbounds: Arc::clone(&current.outbounds),
            pinned_outbounds: Some(Arc::new(pinned)),
            balancers: Arc::clone(&current.balancers),
            observatory: current.observatory.clone(),
            balancer_activity: Mutex::default(),
        });
        true
    }

    /// Take a snapshot; a flow holding it finishes on this generation.
    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        match self.current.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Subscribe to policy changes so generation-owned network work can be cancelled.
    pub fn subscribe_generation(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// The generation currently handed to new snapshots.
    pub fn generation(&self) -> u64 {
        self.snapshot().generation()
    }

    /// Swap in a compiled router and DNS pipeline, bumping the generation.
    pub fn replace(&self, router: Router, dns: Pipeline) -> u64 {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let balancers = Arc::clone(&current.balancers);
        let observatory = current.observatory.clone();
        self.replace_snapshot(&mut current, router, dns, balancers, observatory)
    }

    /// Install a new routing and observation policy while keeping the permitted connectors.
    /// Returns none if a requested connector changed or needs a new transport permit.
    pub fn replace_route_policy(
        &self,
        router: Router,
        dns: Pipeline,
        outbounds: &BTreeMap<String, OutboundConfig>,
        balancers: BTreeMap<String, Balancer>,
        observatory: Option<Arc<ProbeRunner>>,
    ) -> Option<u64> {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if !current.can_reuse_outbounds(outbounds) {
            return None;
        }
        Some(self.replace_snapshot(&mut current, router, dns, Arc::new(balancers), observatory))
    }

    fn replace_snapshot(
        &self,
        current: &mut Arc<RuntimeSnapshot>,
        router: Router,
        dns: Pipeline,
        balancers: Arc<BTreeMap<String, Balancer>>,
        observatory: Option<Arc<ProbeRunner>>,
    ) -> u64 {
        let next = current.generation.saturating_add(1);
        *current = Arc::new(RuntimeSnapshot {
            generation: next,
            router: Arc::new(router.with_generation(next)),
            dns: Arc::new(dns),
            outbounds: Arc::clone(&current.outbounds),
            pinned_outbounds: current.pinned_outbounds.clone(),
            balancers,
            observatory,
            balancer_activity: Mutex::default(),
        });
        self.changes.send_replace(next);
        next
    }

    /// Compile a new configuration outside every lock and swap it in only on success.
    ///
    /// # Errors
    ///
    /// Returns the compile error unchanged; the current snapshot stays in service.
    pub fn reload<E>(
        &self,
        compile: impl FnOnce() -> Result<(Router, Pipeline), E>,
    ) -> Result<u64, E> {
        let (router, dns) = compile()?;
        Ok(self.replace(router, dns))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::{FlowKey, FlowTable, Transport};
    use ordonnanz_dns::{
        AnswerSource, FakeIpPool, PipelineConfig, PipelineOptions, RecordType, Server,
    };
    use ordonnanz_route::{Network, Router, Rule};
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn router(suffix: &str) -> Router {
        Router::compile(&[Rule::new("direct").with_suffixes(&[suffix])], "proxy").expect("compiles")
    }

    fn dns(with_fake_ip: bool) -> Pipeline {
        Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "remote".to_string(),
                address: "udp://198.51.100.53:53".to_string(),
                detour: None,
            }],
            final_server: Some("remote".to_string()),
            fake_ip: if with_fake_ip {
                Some(FakeIpPool::new(std::net::Ipv4Addr::new(198, 18, 0, 0), 8).expect("pool"))
            } else {
                None
            },
            options: PipelineOptions::default(),
            ..PipelineConfig::default()
        })
        .expect("compiles")
    }

    fn query(name: &str) -> Query<'_> {
        Query::domain(name, 443, Network::Tcp)
    }

    #[test]
    fn slow_dns_does_not_hold_up_unrelated_tunnel_queries() {
        use std::sync::mpsc;
        use std::time::Duration;
        struct Controlled {
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        }
        impl Upstream for Controlled {
            fn query(
                &self,
                _: &Server,
                question: &Question,
            ) -> Result<ordonnanz_dns::UpstreamAnswer, DnsError> {
                if question.name == "slow.example" {
                    self.entered.send(()).expect("signal");
                    self.release
                        .recv_timeout(Duration::from_secs(3))
                        .expect("released");
                }
                Ok(ordonnanz_dns::UpstreamAnswer {
                    addresses: vec![IpAddr::from([203, 0, 113, 1])],
                    ttl: 30,
                    cnames: Vec::new(),
                })
            }
            fn bootstrap(&self, _: &str) -> Result<Vec<IpAddr>, DnsError> {
                unreachable!()
            }
        }
        let snapshot = Runtime::new(router("example.ir"), dns(false)).snapshot();
        let (entered, waiting) = mpsc::channel();
        let (resume, release) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        let slow = Arc::clone(&snapshot);
        let first = std::thread::spawn(move || {
            slow.resolve_dns_for_route(
                &Question {
                    name: "slow.example".into(),
                    qtype: RecordType::A,
                },
                &Controlled { entered, release },
                1,
            )
        });
        waiting
            .recv_timeout(Duration::from_secs(2))
            .expect("entered");
        let fast = Arc::clone(&snapshot);
        let second = std::thread::spawn(move || {
            let upstream = Controlled {
                entered: mpsc::channel().0,
                release: mpsc::channel().1,
            };
            let answer = fast.resolve_dns_for_route(
                &Question {
                    name: "fast.example".into(),
                    qtype: RecordType::A,
                },
                &upstream,
                1,
            );
            done.send(answer).expect("send answer");
        });
        let result = finished.recv_timeout(Duration::from_secs(1));
        if result.is_ok() {
            assert_eq!(snapshot.flush_dns_cache(), 1);
        }
        resume.send(()).expect("release");
        first.join().expect("slow worker").expect("slow answer");
        second.join().expect("fast worker");
        result
            .expect("an unrelated DNS query waited for the slow upstream")
            .expect("fast answer");
        assert_eq!(
            snapshot.dns_cache_len(),
            0,
            "flush invalidates pending writes"
        );
    }

    #[test]
    fn an_in_flight_snapshot_keeps_its_router_and_dns_pipeline() {
        let runtime = Runtime::new(router("ir"), dns(true));
        let before = runtime.snapshot();
        assert_eq!(before.generation(), 1);

        let next = runtime.replace(router("de"), dns(true));
        assert_eq!(next, 2);
        assert_eq!(runtime.generation(), 2);

        // The flow that started on generation 1 keeps that router and trace generation.
        assert_eq!(before.route(&query("cdn.example.ir")).outbound, "direct");
        assert_eq!(before.trace(&query("cdn.example.ir")).generation, 1);

        let fresh = runtime.snapshot();
        assert_eq!(fresh.generation(), 2);
        assert_eq!(fresh.route(&query("cdn.example.ir")).outbound, "proxy");
        assert_eq!(fresh.trace(&query("cdn.example.ir")).generation, 2);

        // Each snapshot owns its DNS pipeline, including its FakeIP allocations.
        struct NoUpstream;
        impl Upstream for NoUpstream {
            fn query(
                &self,
                _server: &Server,
                _question: &Question,
            ) -> Result<ordonnanz_dns::UpstreamAnswer, DnsError> {
                Err(DnsError::Upstream("unused".to_string()))
            }
            fn bootstrap(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
                Err(DnsError::Upstream("unused".to_string()))
            }
        }
        let question = Question {
            name: "a.example".to_string(),
            qtype: RecordType::A,
        };
        let resolved = before
            .resolve_dns(&question, &NoUpstream, 1)
            .expect("fakeip answers");
        assert_eq!(resolved.source, AnswerSource::FakeIp);
        let ip = resolved.answers[0];
        assert_eq!(before.reverse_dns(ip).as_deref(), Some("a.example"));
        assert_eq!(fresh.reverse_dns(ip), None);
    }

    #[test]
    fn a_failed_reload_keeps_the_current_snapshot() {
        let runtime = Runtime::new(router("ir"), dns(false));
        let result: Result<u64, &'static str> = runtime.reload(|| Err("compile failed"));
        assert_eq!(result, Err("compile failed"));
        assert_eq!(runtime.generation(), 1);
        assert_eq!(
            runtime.snapshot().route(&query("cdn.example.ir")).outbound,
            "direct"
        );
    }

    #[test]
    fn reloading_under_load_loses_no_flow() {
        let runtime = Arc::new(Runtime::new(router("ir"), dns(true)));
        let table = Arc::new(Mutex::new(FlowTable::new(4096)));
        let ids = Arc::new(Mutex::new(HashSet::new()));
        let completed = Arc::new(AtomicUsize::new(0));
        let workers = 4;
        let per_worker = 500;

        let threads: Vec<_> = (0..workers)
            .map(|worker| {
                let runtime = Arc::clone(&runtime);
                let table = Arc::clone(&table);
                let ids = Arc::clone(&ids);
                let completed = Arc::clone(&completed);
                std::thread::spawn(move || {
                    let question = Question {
                        name: "cdn.example.ir".to_string(),
                        qtype: RecordType::A,
                    };
                    for index in 0..per_worker {
                        let source = SocketAddr::from((
                            [127, 0, 0, 1],
                            10_000 + (worker * per_worker + index) as u16,
                        ));
                        let key = FlowKey::new(
                            Transport::Tcp,
                            source,
                            SocketAddr::from(([203, 0, 113, 7], 443)),
                        );
                        let flow = {
                            let mut table = table.lock().expect("flow table");
                            table.get_or_insert(key)
                        };
                        ids.lock().expect("ids").insert(flow.id.as_u64());

                        let snapshot = runtime.snapshot();
                        let generation = snapshot.generation();
                        let decision = snapshot.route(&query("cdn.example.ir"));
                        let expected = if generation % 2 == 1 {
                            "direct"
                        } else {
                            "proxy"
                        };
                        assert_eq!(decision.outbound, expected);
                        assert_eq!(
                            snapshot.trace(&query("cdn.example.ir")).generation,
                            generation
                        );

                        struct NoUpstream;
                        impl Upstream for NoUpstream {
                            fn query(
                                &self,
                                _server: &Server,
                                _question: &Question,
                            ) -> Result<ordonnanz_dns::UpstreamAnswer, DnsError>
                            {
                                Err(DnsError::Upstream("unused".to_string()))
                            }
                            fn bootstrap(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
                                Err(DnsError::Upstream("unused".to_string()))
                            }
                        }
                        let resolved = snapshot
                            .resolve_dns(&question, &NoUpstream, 10)
                            .expect("fakeip answers");
                        assert_eq!(resolved.source, AnswerSource::FakeIp);
                        completed.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();

        for round in 0..50 {
            let suffix = if round % 2 == 0 { "de" } else { "ir" };
            runtime
                .reload(|| -> Result<(Router, Pipeline), ()> { Ok((router(suffix), dns(true))) })
                .expect("reloads");
        }
        for thread in threads {
            thread.join().expect("worker");
        }

        assert_eq!(completed.load(Ordering::Relaxed), workers * per_worker);
        assert_eq!(runtime.generation(), 51);
        let table = Arc::try_unwrap(table)
            .expect("no other table handles")
            .into_inner()
            .expect("table");
        assert_eq!(
            table.len(),
            workers * per_worker,
            "no flow was lost during reloads"
        );
        assert_eq!(ids.lock().expect("ids").len(), workers * per_worker);
        assert_eq!(table.capacity(), 4096);
    }
}
