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

use ordonnanz_core::FlowId;
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};

use crate::flows::FlowKey;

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
