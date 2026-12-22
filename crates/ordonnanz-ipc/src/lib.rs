//! The helper protocol: versioned requests from the unprivileged core to the privileged
//! helper, and the answers it may give back.
//!
//! Invariants: every request carries the snapshot it was built for, and a request built for
//! an older snapshot is refused rather than applied (a stale apply removes the wrong routes).
//! Packet payloads never travel over IPC: the TUN descriptor is handed over out of band and
//! the data plane reads packets directly from it.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

pub mod parent_watch;

/// Version of the message set. A helper refuses a version it does not implement.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest message the helper accepts, so a compromised core cannot exhaust its memory.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// One message: the snapshot it describes plus the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Message-set version.
    pub version: u32,
    /// Configuration snapshot the request was built from.
    pub snapshot: u64,
    /// What to do.
    pub request: Request,
}

impl Envelope {
    /// Build an envelope for the current snapshot.
    pub fn new(snapshot: u64, request: Request) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            snapshot,
            request,
        }
    }
}

/// What the core may ask the helper to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    /// Create the TUN device and hand its descriptor over.
    OpenTun {
        /// Interface name.
        name: String,
        /// MTU in bytes.
        mtu: u16,
    },
    /// Assign the tunnel interface's local address.
    SetAddress {
        /// Address in CIDR form, for example `10.0.0.2/24`.
        cidr: String,
    },
    /// Replace the routing table entries this product owns.
    ApplyRoutes {
        /// Desired routes.
        routes: Vec<Route>,
    },
    /// Replace the optional Windows OS bypass prefixes routed outside the tunnel.
    ApplyBypass {
        /// IPv4/IPv6 CIDR prefixes that must bypass the tunnel.
        prefixes: Vec<String>,
    },
    /// Enable or disable strict-route protection for outbound port 53/853 traffic.
    SetStrictRoute {
        /// Whether strict route is enabled.
        enabled: bool,
    },
    /// Install the firewall rules that keep traffic inside the tunnel.
    ApplyFirewall {
        /// Names of the rules to install.
        rules: Vec<String>,
        /// Routing marks that must be allowed out.
        allowed_marks: Vec<u32>,
    },
    /// Keep a Linux firewall block in place during an unexpected tunnel teardown.
    ArmKillSwitch {
        /// VPN transport destinations allowed to leave outside the TUN.
        endpoints: Vec<SocketAddr>,
    },
    /// Block Linux internet traffic without a TUN, optionally permitting marked VPN DNS bootstrap.
    HoldKillSwitch {
        /// Physical resolvers allowed for VPN endpoint lookups until the next firewall update.
        bootstrap_dns: Vec<std::net::IpAddr>,
    },
    /// Remove the persistent Linux block when its setting is turned off.
    ReleaseKillSwitch,
    /// Keep the helper firewall active between profile sessions.
    SetProfileSwitchGuard {
        /// Arm the transition block, or finish the transition.
        enabled: bool,
    },
    /// Start or stop capturing DNS on ports 53 and 853.
    SetDnsCapture {
        /// Whether capture is on.
        enabled: bool,
        /// Loopback port to DNAT captured 53/853 traffic to; omitted keeps the drop-only
        /// fail-closed capture.
        #[serde(default)]
        redirect_port: Option<u16>,
    },
    /// Temporarily suspend NetworkManager's connectivity check while a Linux TUN session is
    /// active, or restore the value remembered when it was suspended.
    SuspendNetworkManagerConnectivityCheck {
        /// `true` to suspend and remember the previous setting; `false` to restore it.
        suspended: bool,
    },
    /// Apply a Linux firewall mark to an open socket descriptor passed with the request.
    MarkSocket {
        /// Mark value to apply with `SO_MARK`.
        mark: u32,
    },
    /// Permit a direct-bypass destination through the physical side without installing a
    /// host route that would steal established TUN flows.
    AllowDirect {
        /// Destination address the daemon connects to directly; the port is informational.
        destination: SocketAddr,
    },
    /// Revoke one previously granted direct-bypass permit.
    RevokeDirect {
        /// Destination address to revoke; revoking an absent permit is idempotent.
        destination: SocketAddr,
    },
    /// Add or revoke a macOS or Windows firewall permit for one bound socket.
    SetTestSocketPermit {
        /// Local ephemeral port reserved by the test.
        source_port: u16,
        /// Exact remote endpoint.
        destination: SocketAddr,
        /// True for UDP and false for TCP.
        udp: bool,
        /// True to permit the socket, false to revoke its permit.
        enabled: bool,
    },
    /// Compare the installed state with the desired state and repair only the difference.
    Reconcile {
        /// Routes that should exist.
        routes: Vec<Route>,
    },
    /// Check that the helper is reachable without changing tunnel or system state.
    Ping,
    /// Remove everything this product installed.
    Shutdown,
}

/// One route the helper owns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// Destination in CIDR form.
    pub destination: String,
    /// Gateway, when the route needs one.
    pub gateway: Option<String>,
    /// Interface the route points at.
    pub interface: String,
    /// Metric used to order the route.
    pub metric: u32,
}

/// The helper's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// The request was applied.
    Ok,
    /// The TUN device exists; its descriptor was passed out of band.
    Tun(TunInfo),
    /// The request was refused, with a reason the core logs and surfaces.
    Rejected {
        /// Why.
        reason: RejectReason,
    },
}

/// What the helper knows about a TUN device it created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunInfo {
    /// Interface name.
    pub name: String,
    /// MTU in bytes.
    pub mtu: u16,
}

/// Why the helper refused a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum RejectReason {
    /// The request was built for a snapshot older than the one already applied.
    StaleSnapshot {
        /// Snapshot the core used.
        offered: u64,
        /// Snapshot the helper already applied.
        current: u64,
    },
    /// The helper does not implement this message-set version.
    UnknownVersion {
        /// Version offered by the core.
        version: u32,
    },
    /// A request was syntactically valid but not safe to apply.
    Invalid {
        /// Why, in one line.
        detail: String,
    },
    /// The peer was not authorized by peer credentials or polkit.
    PermissionDenied {
        /// Why authorization failed, in one line.
        detail: String,
    },
}

/// One answer from the helper: the message-set version, the snapshot it answers and the
/// response itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// Message-set version.
    pub version: u32,
    /// Snapshot this answer belongs to.
    pub snapshot: u64,
    /// The answer.
    pub response: Response,
}

impl Reply {
    /// Build a reply for a snapshot.
    pub fn new(snapshot: u64, response: Response) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            snapshot,
            response,
        }
    }
}

/// Encode a reply.
///
/// # Errors
///
/// Returns [`IpcError::TooLarge`] when the encoded message exceeds the limit.
pub fn encode_reply(reply: &Reply) -> Result<Vec<u8>, IpcError> {
    let bytes = serde_json::to_vec(reply).map_err(|_| IpcError::Malformed)?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::TooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Decode a reply, checking the message-set version.
///
/// # Errors
///
/// Returns [`IpcError::Malformed`] for bytes that are not a reply and
/// [`IpcError::UnknownVersion`] for another version.
pub fn decode_reply(bytes: &[u8]) -> Result<Reply, IpcError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::TooLarge(bytes.len()));
    }
    let reply: Reply = serde_json::from_slice(bytes).map_err(|_| IpcError::Malformed)?;
    if reply.version != PROTOCOL_VERSION {
        return Err(IpcError::UnknownVersion {
            offered: reply.version,
        });
    }
    Ok(reply)
}

/// Why a message could not be encoded or accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IpcError {
    /// The message is larger than [`MAX_MESSAGE_BYTES`].
    #[error("message is {0} bytes; the limit is {MAX_MESSAGE_BYTES}")]
    TooLarge(usize),
    /// The bytes are not a message of this protocol.
    #[error("message is malformed")]
    Malformed,
    /// The message-set version is not this one.
    #[error(
        "message-set version {offered} is not supported; this helper speaks {PROTOCOL_VERSION}"
    )]
    UnknownVersion {
        /// Version the core offered.
        offered: u32,
    },
    /// The message describes an older configuration than the applied one.
    #[error("snapshot {offered} is stale; {current} is already applied")]
    StaleSnapshot {
        /// Snapshot the core used.
        offered: u64,
        /// Snapshot the helper already applied.
        current: u64,
    },
}

/// Encode an envelope.
///
/// # Errors
///
/// Returns [`IpcError::TooLarge`] when the encoded message exceeds the limit.
pub fn encode(envelope: &Envelope) -> Result<Vec<u8>, IpcError> {
    let bytes = serde_json::to_vec(envelope).map_err(|_| IpcError::Malformed)?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::TooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Decode and validate an envelope against the snapshot already applied.
///
/// # Errors
///
/// Returns [`IpcError::Malformed`] for bytes that are not a message,
/// [`IpcError::UnknownVersion`] for another version, and [`IpcError::StaleSnapshot`] when the
/// request was built before the applied snapshot.
pub fn decode(bytes: &[u8], applied_snapshot: u64) -> Result<Envelope, IpcError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::TooLarge(bytes.len()));
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| IpcError::Malformed)?;
    if envelope.version != PROTOCOL_VERSION {
        return Err(IpcError::UnknownVersion {
            offered: envelope.version,
        });
    }
    if envelope.snapshot < applied_snapshot {
        return Err(IpcError::StaleSnapshot {
            offered: envelope.snapshot,
            current: applied_snapshot,
        });
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> Route {
        Route {
            destination: "0.0.0.0/1".to_string(),
            gateway: None,
            interface: "tun0".to_string(),
            metric: 5,
        }
    }

    #[test]
    fn every_request_round_trips() {
        let requests = [
            Request::OpenTun {
                name: "tun0".to_string(),
                mtu: 1420,
            },
            Request::ApplyRoutes {
                routes: vec![route()],
            },
            Request::ApplyBypass {
                prefixes: vec!["192.168.0.0/16".to_string()],
            },
            Request::SetStrictRoute { enabled: true },
            Request::ApplyFirewall {
                rules: vec!["drop-v6".to_string()],
                allowed_marks: vec![0x1f],
            },
            Request::SetDnsCapture {
                enabled: true,
                redirect_port: Some(5353),
            },
            Request::SuspendNetworkManagerConnectivityCheck { suspended: true },
            Request::MarkSocket { mark: 4242 },
            Request::AllowDirect {
                destination: "203.0.113.10:443".parse().expect("direct destination"),
            },
            Request::RevokeDirect {
                destination: "203.0.113.10:443".parse().expect("direct destination"),
            },
            Request::Reconcile {
                routes: vec![route()],
            },
            Request::Ping,
            Request::Shutdown,
        ];

        for request in requests {
            let envelope = Envelope::new(7, request);
            let bytes = encode(&envelope).expect("encodes");
            assert_eq!(decode(&bytes, 7).expect("decodes"), envelope);
        }
    }

    #[test]
    fn a_stale_snapshot_is_refused() {
        let envelope = Envelope::new(3, Request::Shutdown);
        let bytes = encode(&envelope).expect("encodes");
        assert_eq!(
            decode(&bytes, 4),
            Err(IpcError::StaleSnapshot {
                offered: 3,
                current: 4
            })
        );
    }

    #[test]
    fn a_newer_snapshot_is_accepted() {
        let envelope = Envelope::new(
            9,
            Request::SetDnsCapture {
                enabled: false,
                redirect_port: None,
            },
        );
        let bytes = encode(&envelope).expect("encodes");
        decode(&bytes, 4).expect("a newer snapshot may be applied");
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let mut envelope = Envelope::new(1, Request::Shutdown);
        envelope.version = 99;
        let bytes = encode(&envelope).expect("encodes");
        assert_eq!(
            decode(&bytes, 1),
            Err(IpcError::UnknownVersion { offered: 99 })
        );
    }

    #[test]
    fn garbage_and_oversized_messages_are_refused() {
        assert_eq!(decode(b"not a message", 0), Err(IpcError::Malformed));

        let oversized = vec![b' '; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            decode(&oversized, 0),
            Err(IpcError::TooLarge(MAX_MESSAGE_BYTES + 1))
        );
    }

    #[test]
    fn a_response_round_trips() {
        let response = Response::Tun(TunInfo {
            name: "tun0".to_string(),
            mtu: 1420,
        });
        let bytes = serde_json::to_vec(&response).expect("encodes");
        assert_eq!(
            serde_json::from_slice::<Response>(&bytes).expect("decodes"),
            response
        );
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::*;

    #[test]
    fn permission_denied_reason_round_trips_in_a_reply() {
        let reply = Reply::new(
            0,
            Response::Rejected {
                reason: RejectReason::PermissionDenied {
                    detail: "polkit denied org.ordonnanz.helper.manage".to_string(),
                },
            },
        );
        let bytes = encode_reply(&reply).expect("encodes");
        let decoded = decode_reply(&bytes).expect("decodes");
        assert_eq!(decoded, reply);
    }
}
