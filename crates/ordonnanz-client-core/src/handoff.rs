//! Outbound core generation selection for a stable tunnel owner.
//!
//! A flow acquires its generation before starting its dial. Replacing the default
//! affects subsequent dials only. Both UDP halves must close before their generation
//! can retire. The caller retains the tunnel device, DNS and leak guards across switches.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use ordonnanz_core::Target;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    BoxFuture, DatagramHalves, DatagramReceiver, DatagramSender, FlowDialer, FlowKey, FlowObserver,
    OutboundError, OutboundIo,
};

/// Why an outbound generation could not be switched or retired.
#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    /// The coordinator is unavailable.
    #[error("outbound handoff state is unavailable")]
    Unavailable,
    /// The currently draining generation must be settled first.
    #[error("a previous outbound generation is still retained")]
    Busy,
    /// Another transition superseded this operation.
    #[error("outbound handoff was superseded")]
    Superseded,
    /// The candidate failed its readiness check.
    #[error("candidate outbound readiness check failed")]
    Probe(#[source] OutboundError),
}

struct Worker {
    id: u64,
    dialer: Arc<dyn FlowDialer>,
    leases: AtomicUsize,
}

struct Lease(Arc<Worker>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.leases.fetch_sub(1, Ordering::Release);
    }
}

struct Retiring {
    worker: Arc<Worker>,
    rollback_available: bool,
}

struct State {
    current: Arc<Worker>,
    retiring: Option<Retiring>,
    revision: u64,
}

/// Selects one outbound worker for future flows and keeps existing flows on their worker.
pub struct FlowHandoff {
    state: Mutex<State>,
}

impl FlowHandoff {
    /// Begin with the existing outbound dialer.
    pub fn new(dialer: Arc<dyn FlowDialer>) -> Self {
        Self {
            state: Mutex::new(State {
                current: Arc::new(Worker {
                    id: 0,
                    dialer,
                    leases: AtomicUsize::new(0),
                }),
                retiring: None,
                revision: 0,
            }),
        }
    }

    /// Probe the candidate and then atomically select it for future dials.
    ///
    /// # Errors
    /// Refuses failed probes or a result superseded by a concurrent transition.
    pub async fn activate<F>(
        &self,
        candidate: Arc<dyn FlowDialer>,
        probe: impl FnOnce(Arc<dyn FlowDialer>) -> F,
    ) -> Result<u64, HandoffError>
    where
        F: Future<Output = Result<(), OutboundError>>,
    {
        let revision = {
            let state = self.state.lock().map_err(|_| HandoffError::Unavailable)?;
            if state.retiring.is_some() {
                return Err(HandoffError::Busy);
            }
            state.revision
        };
        probe(Arc::clone(&candidate))
            .await
            .map_err(HandoffError::Probe)?;
        let mut state = self.state.lock().map_err(|_| HandoffError::Unavailable)?;
        if state.revision != revision {
            return Err(HandoffError::Superseded);
        }
        let id = revision.checked_add(1).ok_or(HandoffError::Unavailable)?;
        let retiring = std::mem::replace(
            &mut state.current,
            Arc::new(Worker {
                id,
                dialer: candidate,
                leases: AtomicUsize::new(0),
            }),
        );
        state.retiring = Some(Retiring {
            worker: retiring,
            rollback_available: true,
        });
        state.revision = id;
        Ok(id)
    }

    /// Send new flows back to the retained worker while the failed generation drains.
    ///
    /// # Errors
    /// Refuses a stale generation or an already completed rollback.
    pub fn rollback(&self, generation: u64) -> Result<(), HandoffError> {
        let mut state = self.state.lock().map_err(|_| HandoffError::Unavailable)?;
        if state.current.id != generation
            || !state
                .retiring
                .as_ref()
                .is_some_and(|entry| entry.rollback_available)
        {
            return Err(HandoffError::Superseded);
        }
        let revision = state
            .revision
            .checked_add(1)
            .ok_or(HandoffError::Unavailable)?;
        let previous = state.retiring.take().ok_or(HandoffError::Superseded)?;
        let retiring = std::mem::replace(&mut state.current, previous.worker);
        state.retiring = Some(Retiring {
            worker: retiring,
            rollback_available: false,
        });
        state.revision = revision;
        Ok(())
    }

    /// Release the retired worker after every flow and pending dial has closed.
    ///
    /// # Errors
    /// Returns an error when the coordinator is unavailable.
    pub fn retire_drained(&self) -> Result<Option<u64>, HandoffError> {
        let retired = {
            let mut state = self.state.lock().map_err(|_| HandoffError::Unavailable)?;
            if !state
                .retiring
                .as_ref()
                .is_some_and(|entry| entry.worker.leases.load(Ordering::Acquire) == 0)
            {
                return Ok(None);
            }
            state.retiring.take()
        };
        Ok(retired.map(|entry| entry.worker.id))
    }

    /// Commit the current switch and release bookkeeping for the previous generation.
    ///
    /// Flows that already hold leases keep the previous worker alive until they close,
    /// but another switch may start before they finish and rollback to the committed
    /// generation is no longer available.
    pub fn commit_retired(&self) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        let retired = state.retiring.take()?;
        Some(retired.worker.id)
    }

    fn lease(&self) -> Result<Lease, OutboundError> {
        let state = self.state.lock().map_err(|_| {
            OutboundError::Io(io::Error::other("outbound handoff state is unavailable"))
        })?;
        state.current.leases.fetch_add(1, Ordering::Relaxed);
        Ok(Lease(Arc::clone(&state.current)))
    }

    fn tcp(
        &self,
        dial: impl FnOnce(
            &dyn FlowDialer,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>>,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        let lease = match self.lease() {
            Ok(lease) => lease,
            Err(error) => return Box::pin(async { Err(error) }),
        };
        let pending = dial(lease.0.dialer.as_ref());
        Box::pin(async move {
            let stream = pending.await?;
            Ok(Box::new(LeasedStream {
                stream,
                _lease: lease,
            }) as Box<dyn OutboundIo>)
        })
    }

    fn udp(
        &self,
        open: impl FnOnce(&dyn FlowDialer) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>>,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        let lease = match self.lease() {
            Ok(lease) => lease,
            Err(error) => return Box::pin(async { Err(error) }),
        };
        let pending = open(lease.0.dialer.as_ref());
        Box::pin(async move {
            let (send, receive) = pending.await?;
            let lease = Arc::new(lease);
            let send: Box<dyn DatagramSender> = Box::new(LeasedDatagrams {
                inner: send,
                _lease: Arc::clone(&lease),
            });
            let receive: Box<dyn DatagramReceiver> = Box::new(LeasedDatagrams {
                inner: receive,
                _lease: lease,
            });
            Ok((send, receive))
        })
    }
}

impl FlowDialer for FlowHandoff {
    fn cached_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        // Release the coordinator lock before consulting the worker's DNS cache.
        let dialer = Arc::clone(&self.state.lock().ok()?.current.dialer);
        dialer.cached_domain(ip)
    }

    fn dial(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        self.tcp(|worker| worker.dial(target))
    }

    fn dial_observed(
        &self,
        target: Target,
        flow_id: u64,
        key: &FlowKey,
        observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        self.tcp(|worker| worker.dial_observed(target, flow_id, key, observer))
    }

    fn open_datagram(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        self.udp(|worker| worker.open_datagram(target))
    }

    fn open_datagram_observed(
        &self,
        target: Target,
        flow_id: u64,
        key: &FlowKey,
        observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        self.udp(|worker| worker.open_datagram_observed(target, flow_id, key, observer))
    }
}

struct LeasedStream {
    stream: Box<dyn OutboundIo>,
    _lease: Lease,
}

impl AsyncRead for LeasedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LeasedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write_vectored(cx, bufs)
    }
}

struct LeasedDatagrams<T> {
    inner: T,
    _lease: Arc<Lease>,
}

impl DatagramSender for LeasedDatagrams<Box<dyn DatagramSender>> {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        self.inner.send_datagram(payload)
    }
}

impl DatagramReceiver for LeasedDatagrams<Box<dyn DatagramReceiver>> {
    fn recv_datagram(&mut self) -> BoxFuture<'_, Result<Vec<u8>, OutboundError>> {
        self.inner.recv_datagram()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    struct WorkerMarker(u8);

    #[tokio::test]
    async fn scheduling_hint_tracks_activation_and_rollback() {
        let ip = "203.0.113.1".parse().unwrap();
        let handoff = FlowHandoff::new(Arc::new(WorkerMarker(1)));
        assert_eq!(handoff.cached_domain(ip).as_deref(), Some("media.example"));
        let id = handoff
            .activate(Arc::new(WorkerMarker(2)), |_| async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(handoff.cached_domain(ip), None);
        handoff.rollback(id).unwrap();
        assert_eq!(handoff.cached_domain(ip).as_deref(), Some("media.example"));
        assert_eq!(handoff.retire_drained().unwrap(), Some(id));
    }

    impl FlowDialer for WorkerMarker {
        fn cached_domain(&self, ip: std::net::IpAddr) -> Option<String> {
            (self.0 == 1 && ip == std::net::Ipv4Addr::new(203, 0, 113, 1))
                .then(|| "media.example".into())
        }

        fn dial(
            &self,
            _: Target,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            let marker = self.0;
            Box::pin(async move {
                let (client, mut server) = tokio::io::duplex(16);
                tokio::spawn(async move {
                    while server.read_u8().await.is_ok() {
                        if server.write_u8(marker).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(Box::new(client) as Box<dyn OutboundIo>)
            })
        }

        fn open_datagram(
            &self,
            _: Target,
        ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
            let marker = self.0;
            Box::pin(async move {
                let sender: Box<dyn DatagramSender> = Box::new(WorkerMarker(marker));
                let receiver: Box<dyn DatagramReceiver> = Box::new(WorkerMarker(marker));
                Ok((sender, receiver))
            })
        }
    }

    impl DatagramSender for WorkerMarker {
        fn send_datagram(&mut self, _: &[u8]) -> BoxFuture<'_, Result<(), OutboundError>> {
            Box::pin(async { Ok(()) })
        }
    }

    impl DatagramReceiver for WorkerMarker {
        fn recv_datagram(&mut self) -> BoxFuture<'_, Result<Vec<u8>, OutboundError>> {
            Box::pin(async { Ok(vec![self.0]) })
        }
    }

    fn target() -> Target {
        Target::new(Host::Domain("target.example".into()), 443)
    }

    async fn echo_from(stream: &mut Box<dyn OutboundIo>) -> u8 {
        stream.write_u8(0).await.unwrap();
        stream.read_u8().await.unwrap()
    }

    #[tokio::test]
    async fn established_and_pending_flows_keep_their_generation_until_they_drain() {
        let handoff = FlowHandoff::new(Arc::new(WorkerMarker(1)));
        let mut incumbent = handoff.dial(target()).await.unwrap();
        assert_eq!(echo_from(&mut incumbent).await, 1);
        let pending = handoff.dial(target());
        let (old_send, mut old_receive) = handoff.open_datagram(target()).await.unwrap();

        let id = handoff
            .activate(Arc::new(WorkerMarker(2)), |candidate| async move {
                let mut probe = candidate.dial(target()).await?;
                probe.write_u8(0).await?;
                if probe.read_u8().await? == 2 {
                    Ok(())
                } else {
                    Err(io::Error::other("unexpected probe reply").into())
                }
            })
            .await
            .unwrap();
        assert_eq!(echo_from(&mut incumbent).await, 1);
        assert_eq!(old_receive.recv_datagram().await.unwrap(), vec![1]);
        let (_, mut new_receive) = handoff.open_datagram(target()).await.unwrap();
        assert_eq!(new_receive.recv_datagram().await.unwrap(), vec![2]);
        let mut new_stream = handoff.dial(target()).await.unwrap();
        assert_eq!(echo_from(&mut new_stream).await, 2);
        assert_eq!(handoff.retire_drained().unwrap(), None);

        drop(incumbent);
        drop(old_send);
        assert_eq!(handoff.retire_drained().unwrap(), None);
        drop(old_receive);
        let mut dialed_late = pending.await.unwrap();
        assert_eq!(echo_from(&mut dialed_late).await, 1);
        drop(dialed_late);
        assert_eq!(handoff.retire_drained().unwrap(), Some(0));
        assert!(matches!(
            handoff.rollback(id),
            Err(HandoffError::Superseded)
        ));
    }

    #[tokio::test]
    async fn committed_retired_generation_does_not_block_another_activation() {
        let handoff = FlowHandoff::new(Arc::new(WorkerMarker(1)));
        let mut first = handoff.dial(target()).await.unwrap();
        assert_eq!(echo_from(&mut first).await, 1);
        let second = handoff
            .activate(Arc::new(WorkerMarker(2)), |_| async { Ok(()) })
            .await
            .unwrap();
        let mut second_connection = handoff.dial(target()).await.unwrap();
        assert_eq!(echo_from(&mut second_connection).await, 2);
        assert!(matches!(
            handoff
                .activate(Arc::new(WorkerMarker(3)), |_| async { Ok(()) })
                .await,
            Err(HandoffError::Busy)
        ));
        assert_eq!(handoff.commit_retired(), Some(0));
        let third = handoff
            .activate(Arc::new(WorkerMarker(3)), |_| async { Ok(()) })
            .await
            .unwrap();
        let mut third_connection = handoff.dial(target()).await.unwrap();
        assert_eq!(echo_from(&mut first).await, 1);
        assert_eq!(echo_from(&mut second_connection).await, 2);
        assert_eq!(echo_from(&mut third_connection).await, 3);
        assert_eq!(handoff.commit_retired(), Some(second));
        assert_eq!(handoff.retire_drained().unwrap(), None);
        assert!(handoff.rollback(third).is_err());
    }

    #[tokio::test]
    async fn a_failed_probe_preserves_the_incumbent_and_rollback_preserves_new_connections() {
        let handoff = FlowHandoff::new(Arc::new(WorkerMarker(1)));
        let failed = handoff
            .activate(Arc::new(WorkerMarker(2)), |_| async {
                Err(io::Error::other("probe failed").into())
            })
            .await;
        assert!(matches!(failed, Err(HandoffError::Probe(_))));
        assert_eq!(
            echo_from(&mut handoff.dial(target()).await.unwrap()).await,
            1
        );
        let id = handoff
            .activate(Arc::new(WorkerMarker(2)), |_| async { Ok(()) })
            .await
            .unwrap();
        let mut opened_before_rollback = handoff.dial(target()).await.unwrap();
        assert!(matches!(
            handoff
                .activate(Arc::new(WorkerMarker(3)), |_| async { Ok(()) })
                .await,
            Err(HandoffError::Busy)
        ));
        handoff.rollback(id).unwrap();
        assert_eq!(echo_from(&mut opened_before_rollback).await, 2);
        assert_eq!(
            echo_from(&mut handoff.dial(target()).await.unwrap()).await,
            1
        );
        assert_eq!(handoff.retire_drained().unwrap(), None);
        drop(opened_before_rollback);
        assert_eq!(handoff.retire_drained().unwrap(), Some(id));
    }

    #[tokio::test]
    async fn a_late_probe_cannot_replace_the_generation_that_already_won() {
        let handoff = Arc::new(FlowHandoff::new(Arc::new(WorkerMarker(1))));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let racing = Arc::clone(&handoff);
        let late = tokio::spawn(async move {
            racing
                .activate(Arc::new(WorkerMarker(2)), |_| async {
                    started_tx.send(()).unwrap();
                    continue_rx.await.unwrap();
                    Ok(())
                })
                .await
        });
        started_rx.await.unwrap();
        handoff
            .activate(Arc::new(WorkerMarker(3)), |_| async { Ok(()) })
            .await
            .unwrap();
        continue_tx.send(()).unwrap();
        assert!(matches!(late.await.unwrap(), Err(HandoffError::Superseded)));
        assert_eq!(
            echo_from(&mut handoff.dial(target()).await.unwrap()).await,
            3
        );
    }
}
