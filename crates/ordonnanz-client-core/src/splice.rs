//! Carrying one TCP flow between two byte streams.
//!
//! A stream flow is two directions that close independently: when the local side stops
//! writing, the peer must still be able to answer (half-close), and only when both directions
//! are done does the flow end. Tokio's `copy_bidirectional` already implements that
//! correctly, so this module composes it and adds what the engine needs: a flow identity, a
//! byte accounting record and a reason for the close.
//!
//! Invariants: bytes are counted exactly once per direction; a half-close is propagated as a
//! write shutdown, never as an abortive close; an I/O error ends the flow with that error
//! instead of a silent success.

use std::io;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use ordonnanz_core::FlowId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, copy_bidirectional};

use crate::flows::FlowKey;

const SMALL_READ: usize = 2048;
const IDLE_RELEASE: std::time::Duration = std::time::Duration::from_secs(5);

/// Per-direction scratch space. Reads return immediately with whatever is available.
/// Two full reads grow the next read, while repeated short reads or idle time release space.
pub struct AdaptiveReadBuffer {
    bytes: Vec<u8>,
    limit: usize,
    full: u8,
    small: u8,
    growth_pool: Option<Arc<Semaphore>>,
    growth: Option<OwnedSemaphorePermit>,
}

impl AdaptiveReadBuffer {
    /// Start small and bound the read size by the caller's existing chunk limit.
    pub fn new(limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            bytes: vec![0; SMALL_READ.min(limit)],
            limit,
            full: 0,
            small: 0,
            growth_pool: None,
            growth: None,
        }
    }

    /// Charge each byte above the initial buffer to a shared pool. Growth never waits.
    pub fn pooled(limit: usize, pool: Arc<Semaphore>) -> Self {
        Self {
            growth_pool: Some(pool),
            ..Self::new(limit)
        }
    }

    fn grow(&mut self) {
        let next = (self.bytes.len() * 2).min(self.limit);
        if let Some(pool) = &self.growth_pool {
            // Large transfers yield headroom to new connections as the pool fills.
            if next > 8192 && next > pool.available_permits() / 2 {
                return;
            }
            let Ok(extra) = u32::try_from(next - self.bytes.len()) else {
                return;
            };
            let Ok(credit) = pool.clone().try_acquire_many_owned(extra) else {
                return;
            };
            match &mut self.growth {
                Some(held) => held.merge(credit),
                None => self.growth = Some(credit),
            }
        }
        self.bytes.resize(next, 0);
    }

    /// Release extra scratch space as soon as the downstream queue stalls.
    pub fn reset(&mut self) {
        self.full = 0;
        self.small = 0;
        if self.bytes.len() > SMALL_READ {
            self.bytes = vec![0; SMALL_READ];
            self.growth = None;
        }
    }

    /// Read one chunk, returning an empty slice at EOF.
    ///
    /// # Errors
    ///
    /// Propagates the underlying stream's read error.
    pub async fn read<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> io::Result<&[u8]> {
        if self.full == 2 {
            self.grow();
            self.full = 0;
        } else if self.small == 8 {
            self.reset();
        }
        let count = if self.bytes.len() > SMALL_READ {
            // AsyncReadExt::read is cancellation safe. Only expanded buffers need a timer.
            match tokio::time::timeout(IDLE_RELEASE, reader.read(&mut self.bytes)).await {
                Ok(result) => result?,
                Err(_) => {
                    self.reset();
                    reader.read(&mut self.bytes).await?
                }
            }
        } else {
            reader.read(&mut self.bytes).await?
        };
        let size = self.bytes.len();
        self.full = if count == size && size < self.limit {
            self.full + 1
        } else {
            0
        };
        self.small = if size > SMALL_READ && count <= SMALL_READ / 2 {
            self.small + 1
        } else {
            0
        };
        Ok(&self.bytes[..count])
    }
}

/// How a flow ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Both directions reached end of stream.
    Closed,
    /// The flow was cancelled by shutdown.
    Cancelled,
}

/// What a finished flow carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedFlow {
    /// The flow's identity.
    pub id: FlowId,
    /// The five-tuple.
    pub key: FlowKey,
    /// Bytes from the local side to the remote side.
    pub bytes_up: u64,
    /// Bytes from the remote side to the local side.
    pub bytes_down: u64,
    /// Why it ended.
    pub reason: CloseReason,
}

/// Carry one flow until both directions close.
///
/// # Errors
///
/// Returns the first I/O error from either direction. A half-close on one side is not an
/// error: the other direction keeps running until it finishes too.
pub async fn carry_flow<L, R>(
    id: FlowId,
    key: FlowKey,
    local: &mut L,
    remote: &mut R,
) -> io::Result<CompletedFlow>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (bytes_up, bytes_down) = copy_bidirectional(local, remote).await?;
    Ok(CompletedFlow {
        id,
        key,
        bytes_up,
        bytes_down,
        reason: CloseReason::Closed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::Transport;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn busy_reader_keeps_serving_when_growth_is_denied_and_releases_idle_credit() {
        let pool = Arc::new(Semaphore::new(2048));
        let mut first = AdaptiveReadBuffer::pooled(8192, pool.clone());
        let mut second = AdaptiveReadBuffer::pooled(8192, pool.clone());
        let payload = vec![1; 65536];
        let mut input = payload.as_slice();
        for expected in [2048, 2048, 4096, 4096, 4096] {
            assert_eq!(first.read(&mut input).await.unwrap().len(), expected);
        }
        assert_eq!(pool.available_permits(), 0);
        for _ in 0..4 {
            assert_eq!(second.read(&mut input).await.unwrap().len(), SMALL_READ);
        }
        let (mut source, mut reader) = duplex(16);
        tokio::spawn(async move {
            tokio::time::sleep(IDLE_RELEASE * 2).await;
            source.write_all(b"ok").await.unwrap();
        });
        assert_eq!(first.read(&mut reader).await.unwrap(), b"ok");
        assert_eq!(pool.available_permits(), 2048);
        assert_eq!(second.read(&mut input).await.unwrap().len(), 4096);
        drop(second);
        assert_eq!(pool.available_permits(), 2048);
    }

    #[tokio::test(start_paused = true)]
    async fn adaptive_reads_follow_bursts_short_replies_and_idle_time() {
        let (mut source, mut reader) = duplex(65536);
        let mut buffer = AdaptiveReadBuffer::new(8192);
        source.write_all(&[7; 20480]).await.unwrap();
        for expected in [2048, 2048, 4096, 4096, 8192] {
            let chunk = buffer.read(&mut reader).await.unwrap();
            assert_eq!(chunk.len(), expected);
            assert!(chunk.iter().all(|byte| *byte == 7));
        }
        for _ in 0..9 {
            source.write_all(b"ok").await.unwrap();
            assert_eq!(buffer.read(&mut reader).await.unwrap(), b"ok");
        }
        assert_eq!(buffer.bytes.capacity(), SMALL_READ);
        source.write_all(&[1; 8192]).await.unwrap();
        for _ in 0..3 {
            buffer.read(&mut reader).await.unwrap();
        }
        assert_eq!(buffer.bytes.len(), 4096);
        tokio::spawn(async move {
            tokio::time::sleep(IDLE_RELEASE * 2).await;
            source.write_all(b"resume").await.unwrap();
        });
        assert_eq!(buffer.read(&mut reader).await.unwrap(), b"resume");
        assert_eq!(buffer.bytes.capacity(), SMALL_READ);
        assert!(buffer.read(&mut reader).await.unwrap().is_empty());
    }

    fn key() -> FlowKey {
        FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40000".parse().expect("fixture address"),
            "198.51.100.1:443".parse().expect("fixture address"),
        )
    }

    #[tokio::test]
    async fn both_directions_are_carried_and_counted() {
        let (mut client_side, mut local) = duplex(1024);
        let (mut remote, mut server_side) = duplex(1024);
        let flow_key = key();

        let flow = tokio::spawn(async move {
            carry_flow(FlowId::from_raw(42), flow_key, &mut local, &mut remote)
                .await
                .expect("the splice succeeds")
        });

        client_side
            .write_all(b"request")
            .await
            .expect("client writes");
        client_side.shutdown().await.expect("client half-closes");

        let mut request = Vec::new();
        server_side
            .read_to_end(&mut request)
            .await
            .expect("server reads");
        assert_eq!(request, b"request");

        server_side
            .write_all(b"response")
            .await
            .expect("server answers");
        server_side.shutdown().await.expect("server half-closes");

        let mut response = Vec::new();
        client_side
            .read_to_end(&mut response)
            .await
            .expect("client reads");
        assert_eq!(response, b"response");

        let completed = flow.await.expect("flow task");
        assert_eq!(completed.id, FlowId::from_raw(42));
        assert_eq!(completed.key, key());
        assert_eq!(completed.bytes_up, b"request".len() as u64);
        assert_eq!(completed.bytes_down, b"response".len() as u64);
        assert_eq!(completed.reason, CloseReason::Closed);
    }

    #[tokio::test]
    async fn a_half_close_is_not_an_abortive_close() {
        let (mut client_side, mut local) = duplex(1024);
        let (mut remote, mut server_side) = duplex(1024);

        let flow = tokio::spawn(async move {
            carry_flow(
                FlowId::from_raw(1),
                FlowKey::new(
                    Transport::Tcp,
                    "10.0.0.2:1".parse().expect("fixture address"),
                    "10.0.0.3:2".parse().expect("fixture address"),
                ),
                &mut local,
                &mut remote,
            )
            .await
        });

        client_side.write_all(b"ping").await.expect("writes");
        client_side.shutdown().await.expect("shuts the write half");

        let mut received = Vec::new();
        server_side
            .read_to_end(&mut received)
            .await
            .expect("the server still reads");
        assert_eq!(received, b"ping");

        // The local side closed its write half, but the response direction is alive.
        server_side
            .write_all(b"late reply")
            .await
            .expect("the server answers after the half-close");
        server_side.shutdown().await.expect("server half-closes");

        let mut reply = Vec::new();
        client_side
            .read_to_end(&mut reply)
            .await
            .expect("the client reads after its half-close");
        assert_eq!(reply, b"late reply");

        flow.await
            .expect("flow task")
            .expect("the flow completes normally");
    }

    #[tokio::test]
    async fn a_vanished_peer_ends_the_flow_without_hanging() {
        let (client_side, mut local) = duplex(64);
        drop(client_side);
        let (mut remote, server_side) = duplex(64);
        drop(server_side);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            carry_flow(
                FlowId::from_raw(2),
                FlowKey::new(
                    Transport::Tcp,
                    "10.0.0.2:1".parse().expect("fixture address"),
                    "10.0.0.3:2".parse().expect("fixture address"),
                ),
                &mut local,
                &mut remote,
            ),
        )
        .await;

        assert!(result.is_ok(), "the flow must not hang");
    }
}
