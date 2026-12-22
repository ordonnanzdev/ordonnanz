//! Bounded asynchronous worker for best-effort process attribution.
//!
//! Invariants: flow admission only submits to a bounded queue and never waits on OS tables;
//! lookups run on worker threads and report results through a weak sink so worker threads
//! never keep the flow ledger alive.

use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, Weak};
use std::thread;

use ordonnanz_client_core::netstack::Admission;
use ordonnanz_platform::attribution::{AttributionOutcome, AttributionResolver, SocketTransport};

const DEFAULT_WORKER_COUNT: usize = 2;
const DEFAULT_QUEUE_CAPACITY: usize = 256;

/// Result callback invoked on a worker thread after one lookup completes.
pub(crate) trait AttributionResultSink: Send + Sync {
    /// Classify a saturated socket before allocating a flow.
    fn admission_class(&self, _outcome: AttributionOutcome) -> Admission {
        Admission::Ordinary
    }
    /// Apply one resolved, unknown or unsupported attribution outcome to a flow record.
    fn attribution_resolved(&self, public_flow_id: u64, outcome: AttributionOutcome);
}

/// One queued client-side socket tuple lookup.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AttributionRequest {
    /// Public flow identifier assigned by the ledger.
    pub flow_id: u64,
    /// Socket transport to match in platform tables.
    pub transport: SocketTransport,
    /// Client-side local endpoint.
    pub local: std::net::SocketAddr,
    /// Client-side remote endpoint.
    pub remote: std::net::SocketAddr,
}

enum Lookup {
    IdleUdp {
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
        pid: u32,
        result: tokio::sync::oneshot::Sender<Option<bool>>,
        _permit: tokio::sync::OwnedSemaphorePermit,
    },
    Flow(AttributionRequest),
    Admission(
        SocketTransport,
        std::net::SocketAddr,
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<Admission>,
    ),
}

/// Cloneable submit handle held by the flow ledger.
#[derive(Clone)]
pub(crate) struct AttributionHandle {
    sender: SyncSender<Lookup>,
    idle_budget: Arc<tokio::sync::Semaphore>,
}

impl AttributionHandle {
    /// Try to enqueue a lookup without ever blocking the packet or admission path.
    pub(crate) fn submit(&self, request: AttributionRequest) -> bool {
        self.sender.try_send(Lookup::Flow(request)).is_ok()
    }

    /// Leave worker queue capacity available for new connections.
    pub(crate) fn udp_owner_present(
        &self,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
        pid: u32,
    ) -> Option<tokio::sync::oneshot::Receiver<Option<bool>>> {
        let permit = self.idle_budget.clone().try_acquire_owned().ok()?;
        let (result, rx) = tokio::sync::oneshot::channel();
        self.sender
            .try_send(Lookup::IdleUdp {
                local,
                remote,
                pid,
                result,
                _permit: permit,
            })
            .ok()?;
        Some(rx)
    }

    /// Share the bounded worker pool without opening a trace or waiting on the TUN thread.
    pub(crate) fn admission(
        &self,
        transport: SocketTransport,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
    ) -> Option<tokio::sync::oneshot::Receiver<Admission>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.sender
            .try_send(Lookup::Admission(transport, local, remote, tx))
            .ok()?;
        Some(rx)
    }
}

/// Start the bounded attribution worker pool with the default queue limits.
pub(crate) fn start_worker(
    resolver: Arc<AttributionResolver>,
    sink: Weak<dyn AttributionResultSink>,
) -> AttributionHandle {
    start_worker_with_limits(resolver, sink, DEFAULT_WORKER_COUNT, DEFAULT_QUEUE_CAPACITY)
}

fn start_worker_with_limits(
    resolver: Arc<AttributionResolver>,
    sink: Weak<dyn AttributionResultSink>,
    worker_count: usize,
    queue_capacity: usize,
) -> AttributionHandle {
    let (sender, receiver) = sync_channel::<Lookup>(queue_capacity.max(1));
    let receiver = Arc::new(Mutex::new(receiver));
    for index in 0..worker_count.max(1) {
        let receiver = Arc::clone(&receiver);
        let resolver = Arc::clone(&resolver);
        let sink = sink.clone();
        let _ = thread::Builder::new()
            .name(format!("attribution-{index}"))
            .spawn(move || {
                loop {
                    let request = {
                        let guard = match receiver.lock() {
                            Ok(guard) => guard,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        match guard.recv() {
                            Ok(request) => request,
                            Err(_) => break,
                        }
                    };
                    match request {
                        Lookup::IdleUdp {
                            local,
                            remote,
                            pid,
                            result,
                            ..
                        } => {
                            use ordonnanz_platform::attribution::AttributionMiss;
                            if result.is_closed() {
                                continue;
                            }
                            let present =
                                match resolver.resolve(SocketTransport::Udp, local, remote) {
                                    AttributionOutcome::Resolved(owner) => Some(owner.pid == pid),
                                    AttributionOutcome::Unknown(
                                        AttributionMiss::NoMatchingSocket
                                        | AttributionMiss::ProcessMissing,
                                    ) => Some(false),
                                    _ => None,
                                };
                            let _ = result.send(present);
                        }
                        Lookup::Flow(request) => {
                            let outcome =
                                resolver.resolve(request.transport, request.local, request.remote);
                            if let Some(sink) = sink.upgrade() {
                                sink.attribution_resolved(request.flow_id, outcome);
                            }
                        }
                        Lookup::Admission(transport, local, remote, tx) => {
                            if tx.is_closed() {
                                continue;
                            }
                            let outcome = resolver.resolve(transport, local, remote);
                            if let Some(sink) = sink.upgrade() {
                                let _ = tx.send(sink.admission_class(outcome));
                            }
                        }
                    }
                }
            });
    }
    AttributionHandle {
        sender,
        idle_budget: Arc::new(tokio::sync::Semaphore::new(8)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Condvar;
    use std::time::Duration;

    use ordonnanz_platform::attribution::{
        AttributionTableError, ProcessIdentity, ProcessIdentityTable, SocketOwnerTable,
    };

    struct BlockingSockets {
        started: Arc<(Mutex<bool>, Condvar)>,
        released: Arc<(Mutex<bool>, Condvar)>,
    }

    impl SocketOwnerTable for BlockingSockets {
        fn owner_pid(
            &self,
            _transport: SocketTransport,
            _local: SocketAddr,
            _remote: SocketAddr,
        ) -> Result<Option<u32>, AttributionTableError> {
            let (started_lock, started_signal) = &*self.started;
            *started_lock.lock().expect("started lock") = true;
            started_signal.notify_all();
            let (release_lock, release_signal) = &*self.released;
            let mut released = release_lock.lock().expect("release lock");
            while !*released {
                released = release_signal.wait(released).expect("release wait");
            }
            Ok(Some(4242))
        }
    }

    struct StaticProcesses;

    impl ProcessIdentityTable for StaticProcesses {
        fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
            Ok(Some(ProcessIdentity {
                name: "Example".to_string(),
                executable_path: Some("/opt/example/Example".to_string()),
                bundle_id: None,
                pid,
            }))
        }
    }

    struct NullSink;

    impl AttributionResultSink for NullSink {
        fn attribution_resolved(&self, _public_flow_id: u64, _outcome: AttributionOutcome) {}
    }

    #[test]
    fn bounded_queue_rejects_without_blocking_when_workers_are_slow() {
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let released = Arc::new((Mutex::new(false), Condvar::new()));
        let sockets = Arc::new(BlockingSockets {
            started: Arc::clone(&started),
            released: Arc::clone(&released),
        });
        let resolver = Arc::new(AttributionResolver::new(sockets, Arc::new(StaticProcesses)));
        let sink: Arc<dyn AttributionResultSink> = Arc::new(NullSink);
        let handle = start_worker_with_limits(resolver, Arc::downgrade(&sink), 1, 1);
        let request = AttributionRequest {
            flow_id: 1,
            transport: SocketTransport::Tcp,
            local: "10.0.0.2:40000".parse().expect("local"),
            remote: "203.0.113.10:443".parse().expect("remote"),
        };
        // First enters and blocks the single worker; second fills the queue; third overflows.
        assert!(handle.submit(request));
        let (started_lock, started_signal) = &*started;
        let mut worker_started = started_lock.lock().expect("started lock");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !*worker_started {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero(), "worker did not start");
            let (guard, _) = started_signal
                .wait_timeout(worker_started, remaining)
                .expect("started wait");
            worker_started = guard;
        }
        drop(worker_started);
        assert!(handle.submit(request));
        assert!(
            !handle.submit(request),
            "full bounded queue rejects immediately"
        );
        let (release_lock, release_signal) = &*released;
        *release_lock.lock().expect("release lock") = true;
        release_signal.notify_all();
    }
}
