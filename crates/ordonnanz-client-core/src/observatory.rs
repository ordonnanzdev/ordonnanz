//! Per-session outbound health observation. The network callback runs outside the shared
//! state, and dropping the runner cancels every outstanding probe.

use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ordonnanz_route::balancer::{Balancer, Observation, Outcome, ProbeHistory, Samples, Snapshot};
use tokio::task::JoinSet;

use crate::connector::OutboundConfig;
use crate::snapshot::{Runtime, RuntimeSnapshot};
use crate::tun::BoxFuture;

type ProbeOutbound = dyn Fn(OutboundConfig) -> BoxFuture<'static, bool> + Send + Sync;

/// Session-owned observation state and its network callback.
pub struct ProbeRunner {
    observatory: Observatory,
    probe: Arc<ProbeOutbound>,
}

impl std::fmt::Debug for ProbeRunner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProbeRunner")
            .finish_non_exhaustive()
    }
}

impl ProbeRunner {
    /// Prepare a runner that can be started by the session owning the connectors.
    pub fn new(
        subjects: Vec<String>,
        schedule: ProbeSchedule,
        probe: impl Fn(OutboundConfig) -> BoxFuture<'static, bool> + Send + Sync + 'static,
    ) -> Self {
        Self {
            observatory: Observatory::new(subjects, schedule),
            probe: Arc::new(probe),
        }
    }

    /// Choose an outbound from the latest observations without performing network I/O.
    pub fn select<'a>(&self, balancer: &'a Balancer) -> Outcome<'a> {
        self.observatory.select(balancer, Instant::now())
    }

    /// Read all configured subjects and their current observations without starting a probe.
    pub fn readings(&self) -> Vec<ProbeReading> {
        self.observatory.readings_at(Instant::now())
    }

    /// Whether this observer retains enough history for a stability estimate.
    pub fn tracks_stability(&self) -> bool {
        !self.observatory.schedule.retain_samples || self.observatory.schedule.window.get() >= 3
    }

    /// Compare only approved members against the selected exit. Return ordinary and
    /// interactive choices from the same observation window without scheduling I/O.
    pub fn preferred_routes<'a>(
        &self,
        group: &'a Balancer,
        selected: &'a str,
        allowed: impl Fn(&str) -> bool,
    ) -> (&'a str, &'a str) {
        use ordonnanz_route::balancer::Strategy;
        if !self.tracks_stability()
            || !matches!(
                group.strategy(),
                Strategy::Random | Strategy::RoundRobin | Strategy::LeastPing
            )
        {
            return (selected, selected);
        }
        let state = self
            .observatory
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let sample = |tag: &str| {
            let entry = state.stability.get(tag)?;
            let stats = entry.samples?;
            (now.saturating_duration_since(entry.observed_at) <= self.observatory.max_age
                && stats.total >= 3)
                .then_some((entry.rtt, stats))
        };
        let Some((latest, base)) = sample(selected) else {
            return (selected, selected);
        };
        // A probe failure is an availability signal, not a game loss percentage.
        // Require a clean alternative even if the current choice is unreliable.
        let mut best = [(Duration::MAX, selected); 2];
        for member in group.members() {
            let Some((Some(last), stats)) = sample(member) else {
                continue;
            };
            if stats.failed != 0 || !allowed(member) {
                continue;
            }
            for (slot, cost) in best.iter_mut().zip(route_costs(last, stats)) {
                if cost < slot.0 {
                    *slot = (cost, member);
                }
            }
        }
        let baseline = route_costs(latest.unwrap_or(Duration::MAX), base);
        let choose = |index: usize| {
            let (cost, tag) = best[index];
            let current = baseline[index];
            let margin = if index == 0 {
                Duration::from_millis(15).max(current / 5)
            } else {
                Duration::from_millis(10).max(current / 10)
            };
            if !allowed(selected)
                || latest.is_none()
                || base.failed > 0
                || current.saturating_sub(cost) >= margin
            {
                tag
            } else {
                selected
            }
        };
        (choose(0), choose(1))
    }

    /// Run through the same prepared connectors the data path uses for this generation.
    pub async fn run(&self, snapshot: Arc<RuntimeSnapshot>) {
        let probe = Arc::clone(&self.probe);
        self.observatory
            .run(move |tag| {
                let outbound = snapshot.outbound(&tag).cloned();
                let probe = Arc::clone(&probe);
                async move {
                    match outbound {
                        Some(outbound) => probe(outbound).await,
                        None => false,
                    }
                }
            })
            .await;
    }
}

/// Follow the runtime's active observation policy until the owning session cancels the task.
pub async fn follow_observatory(runtime: Arc<Runtime>) {
    let mut changes = runtime.subscribe_generation();
    loop {
        changes.borrow_and_update();
        let snapshot = runtime.snapshot();
        if let Some(observer) = snapshot.observatory().cloned() {
            tokio::select! {
                biased;
                result = changes.changed() => if result.is_err() { return; },
                () = observer.run(snapshot) => {
                    if changes.changed().await.is_err() {
                        return;
                    }
                }
            }
        } else if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Freshness and reachability of a monitored outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeHealth {
    /// No probe has completed.
    Pending,
    /// The last result is too old for routing decisions.
    Stale,
    /// A current result indicates the outbound is reachable.
    Healthy,
    /// A current result indicates the outbound is unreachable.
    Unreachable,
}

/// Read-only health and timing for a monitored outbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReading {
    /// Configured outbound tag.
    pub tag: String,
    /// Health of the latest result.
    pub health: ProbeHealth,
    /// Age of the latest result, including stale results.
    pub age: Option<Duration>,
    /// Latest RTT used by routing, when fresh and available.
    pub rtt: Option<Duration>,
    /// Current window statistics.
    pub samples: Option<Samples>,
}

/// Scheduling and retention policy for one session's probes.
#[derive(Debug, Clone, Copy)]
pub struct ProbeSchedule {
    /// Pause after each complete round.
    pub interval: Duration,
    /// Deadline for each outbound attempt, including connection establishment.
    pub timeout: Duration,
    /// Maximum number of concurrent attempts per round.
    pub concurrency: NonZeroUsize,
    /// Number of recent results retained for each outbound.
    pub window: NonZeroUsize,
    /// Include window statistics for burst observations.
    pub retain_samples: bool,
}

#[derive(Default)]
struct State {
    stability: BTreeMap<String, Observation>,
    history: BTreeMap<String, ProbeHistory>,
    observations: BTreeMap<String, Observation>,
}

// Average response time dominates bulk traffic. For games, also account for
// a bad latest result and give variation twice the weight.
fn route_costs(last: Duration, stats: Samples) -> [Duration; 2] {
    [
        stats.average.saturating_add(stats.deviation),
        last.max(
            stats
                .average
                .saturating_add(stats.deviation.saturating_mul(2)),
        ),
    ]
}

/// Bounded observation state and the scheduler that updates it.
pub struct Observatory {
    subjects: Vec<String>,
    schedule: ProbeSchedule,
    max_age: Duration,
    sample_age: Duration,
    state: Mutex<State>,
    runner: tokio::sync::Mutex<()>,
}

impl Observatory {
    /// Prepare a session without performing I/O. Duplicate tags are probed once per round.
    pub fn new(mut subjects: Vec<String>, schedule: ProbeSchedule) -> Self {
        subjects.sort_unstable();
        subjects.dedup();
        let batches = subjects.len().div_ceil(schedule.concurrency.get());
        let batches = u32::try_from(batches).unwrap_or(u32::MAX);
        let max_age = schedule
            .timeout
            .saturating_mul(batches)
            .saturating_add(schedule.interval)
            .saturating_mul(2);
        let window = u32::try_from(schedule.window.get()).unwrap_or(u32::MAX);
        Self {
            subjects,
            schedule,
            max_age,
            sample_age: max_age.saturating_mul(window),
            state: Mutex::new(State::default()),
            runner: tokio::sync::Mutex::new(()),
        }
    }

    /// Choose a member using one consistent view of fresh observations.
    pub fn select<'a>(&self, balancer: &'a Balancer, now: Instant) -> Outcome<'a> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        balancer.select(Some(Snapshot {
            now,
            max_age: self.max_age,
            observations: &state.observations,
        }))
    }

    fn readings_at(&self, now: Instant) -> Vec<ProbeReading> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        self.subjects
            .iter()
            .map(|tag| {
                let latest = state.observations.get(tag);
                let age = latest.map(|sample| now.saturating_duration_since(sample.observed_at));
                let current = latest.filter(|_| age.is_some_and(|age| age <= self.max_age));
                let health = match current {
                    Some(result) if result.healthy => ProbeHealth::Healthy,
                    Some(_) => ProbeHealth::Unreachable,
                    None if latest.is_some() => ProbeHealth::Stale,
                    None => ProbeHealth::Pending,
                };
                ProbeReading {
                    tag: tag.clone(),
                    health,
                    age,
                    rtt: current.and_then(|result| result.rtt),
                    samples: current.and_then(|result| result.samples),
                }
            })
            .collect()
    }

    /// Run one probe loop until the owning session cancels the future.
    ///
    /// The callback receives a concrete outbound tag and must use that connector directly.
    /// It returns success only after the configured probe endpoint answers. A replacement
    /// runner waits for the previous runner to release the session.
    pub async fn run<F, Fut>(&self, probe: F)
    where
        F: Fn(String) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        if self.subjects.is_empty() {
            return;
        }
        let _runner = self.runner.lock().await;
        *self.state.lock().unwrap_or_else(|error| error.into_inner()) = State::default();

        loop {
            let mut pending = self.subjects.iter();
            let mut in_flight = JoinSet::new();
            for tag in pending.by_ref().take(self.schedule.concurrency.get()) {
                start_probe(
                    &mut in_flight,
                    tag.clone(),
                    self.schedule.timeout,
                    probe.clone(),
                );
            }
            while let Some(result) = in_flight.join_next().await {
                if let Ok((tag, finished, rtt)) = result {
                    self.record(tag, finished, rtt);
                }
                if let Some(tag) = pending.next() {
                    start_probe(
                        &mut in_flight,
                        tag.clone(),
                        self.schedule.timeout,
                        probe.clone(),
                    );
                }
            }
            tokio::time::sleep(self.schedule.interval).await;
        }
    }

    fn record(&self, tag: String, now: Instant, rtt: Option<Duration>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Background monitoring exposes only the latest result to the configured
        // balancer. Reuse its attempts privately without increasing probe frequency.
        let (window, age) = if self.schedule.retain_samples {
            (self.schedule.window, self.sample_age)
        } else {
            (
                NonZeroUsize::new(5).unwrap_or(NonZeroUsize::MIN),
                self.max_age.saturating_mul(5),
            )
        };
        let mut observation = state
            .history
            .entry(tag.clone())
            .or_default()
            .record(now, rtt, window, age);
        state.stability.insert(
            tag.clone(),
            Observation {
                rtt,
                healthy: rtt.is_some(),
                ..observation
            },
        );
        if !self.schedule.retain_samples {
            observation.samples = None;
            observation.rtt = rtt;
            observation.healthy = rtt.is_some();
        }
        state.observations.insert(tag, observation);
    }
}

fn start_probe<F, Fut>(
    tasks: &mut JoinSet<(String, Instant, Option<Duration>)>,
    tag: String,
    timeout: Duration,
    probe: F,
) where
    F: Fn(String) -> Fut + Send + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    tasks.spawn(async move {
        let started = Instant::now();
        let subject = tag.clone();
        let success = tokio::time::timeout(timeout, async move { probe(subject).await })
            .await
            .unwrap_or(false);
        let finished = Instant::now();
        (
            tag,
            finished,
            success.then(|| finished.duration_since(started)),
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_route::balancer::{Membership, Strategy};

    #[tokio::test]
    async fn policy_replacement_cancels_the_old_probe_and_uses_the_pinned_endpoint() {
        use ordonnanz_dns::{Pipeline, PipelineConfig};
        use ordonnanz_route::Router;

        struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let outbounds = [(
            "edge".into(),
            crate::connector::OutboundConfig::Vless(crate::outbound::VlessOutboundConfig {
                udp_mode: Default::default(),
                server: "edge.example".into(),
                port: 443,
                uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
                flow: None,
                encryption: None,
                tls: None,
                xhttp: None,
                post_quantum: Default::default(),
                mark: None,
            }),
        )]
        .into();
        let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
        let (drop_signal, dropped) = tokio::sync::oneshot::channel();
        let drop_signal = Mutex::new(Some(drop_signal));
        let probe_schedule = ProbeSchedule {
            timeout: Duration::from_secs(30),
            ..schedule(1)
        };
        let observer = Arc::new(ProbeRunner::new(
            vec!["edge".into()],
            probe_schedule,
            move |outbound| {
                let guard = NotifyOnDrop(drop_signal.lock().expect("lock").take());
                entered
                    .send((
                        outbound.server().to_string(),
                        outbound.port(),
                        outbound.mark(),
                    ))
                    .expect("signal start");
                Box::pin(async move {
                    let _guard = guard;
                    std::future::pending::<bool>().await
                })
            },
        ));
        let router = || Router::compile(&[], "edge").expect("router");
        let dns = || Pipeline::new(PipelineConfig::default()).expect("DNS");
        let runtime = Arc::new(Runtime::with_observatory(
            router(),
            dns(),
            outbounds,
            BTreeMap::new(),
            Some(observer),
        ));
        assert!(runtime.pin_transport_outbounds(
            &[("edge", "192.0.2.3:8443".parse().expect("IP"))].into(),
            Some(42)
        ));
        let task = tokio::spawn(follow_observatory(Arc::clone(&runtime)));
        let selected = tokio::time::timeout(Duration::from_secs(2), started.recv())
            .await
            .expect("starts");
        assert_eq!(selected, Some(("192.0.2.3".into(), 8443, Some(42))));
        assert!(
            runtime
                .replace_route_policy(router(), dns(), &BTreeMap::new(), BTreeMap::new(), None)
                .is_some()
        );
        tokio::time::timeout(Duration::from_secs(2), dropped)
            .await
            .expect("cancelled")
            .expect("dropped");
        task.abort();
    }

    fn schedule(window: usize) -> ProbeSchedule {
        ProbeSchedule {
            interval: Duration::from_secs(60),
            timeout: Duration::from_millis(30),
            concurrency: NonZeroUsize::MIN,
            window: NonZeroUsize::new(window).expect("positive window"),
            retain_samples: true,
        }
    }

    fn balancer(subjects: &[String]) -> Balancer {
        Balancer::compile(
            subjects,
            Membership::Members(subjects),
            Strategy::LeastPing,
            None,
        )
        .expect("group")
    }

    #[test]
    fn measured_routes_separate_jitter_from_bulk_and_recover_from_failures() {
        let tags = vec!["a".to_string(), "b".to_string()];
        let group = balancer(&tags);
        for burst in [true, false] {
            let mut config = schedule(if burst { 5 } else { 1 });
            config.retain_samples = burst;
            let runner = ProbeRunner::new(tags.clone(), config, |_| Box::pin(async { true }));
            let choose = || runner.preferred_routes(&group, "a", |_| true);
            let record = |tag: &str, ms: Option<u64>| {
                runner
                    .observatory
                    .record(tag.into(), Instant::now(), ms.map(Duration::from_millis))
            };
            for value in [10, 10] {
                record("a", Some(value));
                record("b", Some(50));
            }
            assert_eq!(choose(), ("a", "a"));
            record("a", Some(60));
            record("b", Some(50));
            assert_eq!(choose(), ("a", "b"));
            record("a", None);
            assert_eq!(choose(), ("b", "b"));
            assert_eq!(
                runner.preferred_routes(&group, "a", |tag| tag != "b"),
                ("a", "a")
            );
            assert_eq!(runner.readings()[0].samples.is_some(), burst);
            record("b", None);
            assert_eq!(choose(), ("a", "a"));
            for _ in 0..5 {
                record("a", Some(25));
                record("b", Some(20));
            }
            assert_eq!(choose(), ("a", "a"));
            let failover =
                Balancer::compile(&tags, Membership::Members(&tags), Strategy::Failover, None)
                    .unwrap();
            record("a", None);
            assert_eq!(
                runner.preferred_routes(&failover, "a", |_| true),
                ("a", "a")
            );
            runner
                .observatory
                .state
                .lock()
                .unwrap()
                .stability
                .get_mut("b")
                .unwrap()
                .observed_at = Instant::now() - runner.observatory.max_age - Duration::from_secs(1);
            assert_eq!(choose(), ("a", "a"));
        }
    }

    #[test]
    fn bounded_windows_remove_old_samples_and_expire_health() {
        let subjects = vec!["peer".to_string()];
        let group = balancer(&subjects);
        let observer = Observatory::new(subjects, schedule(2));
        let now = Instant::now();
        assert_eq!(observer.readings_at(now)[0].health, ProbeHealth::Pending);
        observer.record("peer".to_string(), now, Some(Duration::from_millis(20)));
        observer.record("peer".to_string(), now, Some(Duration::from_millis(40)));
        {
            let state = observer.state.lock().expect("lock");
            let samples = state.observations["peer"].samples.expect("samples");
            assert_eq!(samples.average, Duration::from_millis(30));
            assert_eq!(samples.deviation, Duration::from_millis(10));
        }
        observer.record("peer".to_string(), now, None);

        assert_eq!(observer.select(&group, now), Outcome::Member("peer"));
        let reading = &observer.readings_at(now)[0];
        assert_eq!(reading.health, ProbeHealth::Healthy);
        assert_eq!(reading.rtt, Some(Duration::from_millis(40)));
        assert_eq!(reading.samples.expect("current samples").failed, 1);
        assert_eq!(
            observer.select(&group, now + observer.max_age + Duration::from_millis(1)),
            Outcome::Unavailable
        );
        let later_readings =
            observer.readings_at(now + observer.max_age + Duration::from_millis(1));
        assert_eq!(later_readings[0].health, ProbeHealth::Stale);
        assert!(later_readings[0].age.is_some());
        assert!(later_readings[0].rtt.is_none());
        assert!(later_readings[0].samples.is_none());
        observer.record("peer".to_string(), now, None);
        assert_eq!(observer.select(&group, now), Outcome::Unavailable);
        observer.record("peer".to_string(), now, Some(Duration::from_millis(15)));
        assert_eq!(observer.select(&group, now), Outcome::Member("peer"));
        let later = now + observer.sample_age + Duration::from_secs(1);
        observer.record("peer".to_string(), later, None);
        assert_eq!(observer.select(&group, later), Outcome::Unavailable);
    }

    #[tokio::test]
    async fn a_probe_deadline_allows_the_next_subject_to_run() {
        let subjects = vec!["blocked".to_string(), "ready".to_string()];
        let observer = Arc::new(Observatory::new(subjects, schedule(1)));
        let running = observer.clone();
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            running
                .run(move |tag| {
                    let started = started.clone();
                    async move {
                        started.send(tag.clone()).expect("receiver");
                        if tag == "blocked" {
                            std::future::pending::<()>().await;
                        }
                        true
                    }
                })
                .await;
        });

        let observed = tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(starts.recv().await.as_deref(), Some("blocked"));
            assert_eq!(starts.recv().await.as_deref(), Some("ready"));
        })
        .await;
        assert!(observed.is_ok());
        task.abort();
        let _ = task.await;
        assert!(observer.runner.try_lock().is_ok());
    }

    #[tokio::test]
    async fn cancellation_drops_an_in_flight_probe() {
        let mut config = schedule(1);
        config.timeout = Duration::from_secs(60);
        let observer = Arc::new(Observatory::new(vec!["peer".to_string()], config));
        let running = observer.clone();
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            running
                .run(move |_| {
                    let started = started.clone();
                    async move {
                        let _keep_alive = started;
                        _keep_alive.send(()).expect("receiver");
                        std::future::pending::<bool>().await
                    }
                })
                .await;
        });

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), starts.recv())
                .await
                .expect("starts"),
            Some(())
        );
        task.abort();
        let _ = task.await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), starts.recv())
                .await
                .expect("drops probe"),
            None
        );
    }

    #[tokio::test]
    async fn a_replacement_runner_starts_after_the_previous_runner_stops() {
        let mut config = schedule(1);
        config.timeout = Duration::from_secs(60);
        let health = Arc::new(Observatory::new(vec!["peer".to_string()], config));
        let (events, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let run =
            |label, observer: Arc<Observatory>, events: tokio::sync::mpsc::UnboundedSender<u8>| {
                tokio::spawn(async move {
                    observer
                        .run(move |_| {
                            let events = events.clone();
                            async move {
                                events.send(label).expect("receiver");
                                std::future::pending::<bool>().await
                            }
                        })
                        .await;
                })
            };
        let first = run(1, health.clone(), events.clone());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), starts.recv())
                .await
                .expect("first"),
            Some(1)
        );
        let second = run(2, health.clone(), events);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), starts.recv())
                .await
                .is_err()
        );
        first.abort();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), starts.recv())
                .await
                .expect("replacement"),
            Some(2)
        );
        second.abort();
    }
}
