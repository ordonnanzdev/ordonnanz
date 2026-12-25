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
pub const PROTOCOL_VERSION: u32 = 2;

/// Largest message the helper accepts, so a compromised core cannot exhaust its memory.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// The only endpoint port accepted by recovery diagnostic and repair requests.
pub const RECOVERY_PORT: u16 = 53;

/// Capability identifiers reported by helpers that implement the recovery protocol.
pub const RECOVERY_CAPABILITIES: &[&str] = &[
    "helper-status",
    "port-owner-list",
    "port-owner-stop",
    "service-stop-restore",
    "owned-state-reconcile",
    "dns-cache-flush",
    "helper-session-reset",
];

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
    /// Replace optional OS bypass prefixes (Windows) and toggle built-in private-network guard
    /// permits.
    ApplyBypass {
        /// IPv4/IPv6 CIDR prefixes that must bypass the tunnel (Windows only).
        prefixes: Vec<String>,
        /// Also permit built-in private network ranges through the fail-closed guard.
        #[serde(default)]
        private_direct: bool,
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
    /// Report helper protocol version, executable version and recovery capabilities.
    HelperStatus,
    /// List the processes and services holding a loopback or wildcard endpoint on `port`.
    ListPortOwners {
        /// Endpoint port; recovery only accepts [`RECOVERY_PORT`].
        port: u16,
    },
    /// Stop one verified ordinary process that owns a recovery-port endpoint.
    StopPortOwner {
        /// Endpoint port; recovery only accepts [`RECOVERY_PORT`].
        port: u16,
        /// Endpoint transport.
        transport: PortTransport,
        /// Endpoint address as reported by a fresh listing.
        address: String,
        /// Process identifier from the fresh listing.
        pid: u32,
        /// Opaque helper identity from the fresh listing.
        identity: String,
    },
    /// Stop one verified service-hosted recovery-port owner and remember its prior state.
    StopPortService {
        /// Endpoint port; recovery only accepts [`RECOVERY_PORT`].
        port: u16,
        /// Service name from a fresh port-owner listing.
        service_name: String,
    },
    /// Restore every service stopped by recovery and report restore failures.
    RestoreRecoveryServices,
    /// Reconcile or clear product-owned routes, DNS, firewall, adapter and helper state.
    ReconcileOwnedState,
    /// Flush the operating system DNS cache where that cache is present.
    FlushDnsCache,
    /// Reset helper session state and clean a pending session before a new attempt.
    ResetHelperSession,
    /// Check that the helper is reachable without changing tunnel or system state.
    Ping,
    /// Remove everything this product installed.
    Shutdown,
}

impl Request {
    /// Whether this request belongs to the Auto Recovery diagnostic/repair set.
    #[must_use]
    pub const fn is_recovery(&self) -> bool {
        matches!(
            self,
            Self::HelperStatus
                | Self::ListPortOwners { .. }
                | Self::StopPortOwner { .. }
                | Self::StopPortService { .. }
                | Self::RestoreRecoveryServices
                | Self::ReconcileOwnedState
                | Self::FlushDnsCache
                | Self::ResetHelperSession
        )
    }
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

/// Endpoint transport reported by recovery diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortTransport {
    /// UDP endpoint.
    Udp,
    /// TCP endpoint.
    Tcp,
}

/// Safe description of one process or service holding a recovery-port endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortOwner {
    /// Endpoint transport.
    pub transport: PortTransport,
    /// Endpoint address such as `127.0.0.1:53` or `[::1]:53`.
    pub address: String,
    /// Process identifier.
    pub pid: u32,
    /// Base process name only; never a full executable path.
    pub process_name: String,
    /// Friendly application label, when known without exposing a path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_label: Option<String>,
    /// Hosting service name, when the process is service-hosted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Whether the owner is an OS-critical protected process.
    pub protected: bool,
    /// Whether the owner is an Ordonnanz product process.
    pub own_product: bool,
    /// Opaque helper identity revalidated at stop time; never logged or shown in the UI.
    pub identity: String,
}

/// Helper protocol and capability information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperStatusInfo {
    /// Message-set protocol version.
    pub protocol: u32,
    /// Helper executable version.
    pub version: String,
    /// Recovery capability identifiers supported by this helper build.
    pub capabilities: Vec<String>,
}

impl HelperStatusInfo {
    /// Describe the running helper with the shared recovery capabilities.
    #[must_use]
    pub fn current() -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            capabilities: RECOVERY_CAPABILITIES
                .iter()
                .map(|capability| (*capability).to_string())
                .collect(),
        }
    }
}

/// Why a recovery stop request was refused before touching the OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerStopRejection {
    /// The request named a port other than [`RECOVERY_PORT`].
    InvalidPort,
    /// No owner matched the reported endpoint and process.
    NotFound,
    /// The owner changed identity since the listing was produced.
    IdentityChanged,
    /// The owner is a protected OS process.
    Protected,
    /// The owner is an Ordonnanz product process (managed through the core lifecycle).
    OwnProduct,
    /// The owner is service-hosted and must use the service repair path.
    ServiceHosted,
}

impl OwnerStopRejection {
    /// Safe user-facing refusal detail.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::InvalidPort => "recovery operations only accept port 53",
            Self::NotFound => "the reported endpoint owner is no longer present",
            Self::IdentityChanged => "the endpoint owner changed since the listing",
            Self::Protected => "refusing to stop an OS-protected process",
            Self::OwnProduct => "Ordonnanz processes are managed by the core lifecycle",
            Self::ServiceHosted => "the owner is service-hosted; use the service repair path",
        }
    }
}

/// Validate a recovery request port.
///
/// # Errors
///
/// Returns a safe refusal detail for any port other than [`RECOVERY_PORT`].
pub fn validate_recovery_port(port: u16) -> Result<(), &'static str> {
    if port == RECOVERY_PORT {
        Ok(())
    } else {
        Err(OwnerStopRejection::InvalidPort.detail())
    }
}

/// Revalidate one ordinary port owner from a fresh listing before stopping it.
///
/// # Errors
///
/// Returns the specific rejection reason when the port is not the recovery port, the
/// owner is absent, its identity changed, or it is protected/own/service-hosted.
pub fn verify_owner_for_stop<'a>(
    owners: &'a [PortOwner],
    port: u16,
    transport: PortTransport,
    address: &str,
    pid: u32,
    identity: &str,
) -> Result<&'a PortOwner, OwnerStopRejection> {
    if port != RECOVERY_PORT {
        return Err(OwnerStopRejection::InvalidPort);
    }
    let Some(owner) = owners
        .iter()
        .find(|owner| owner.transport == transport && owner.address == address && owner.pid == pid)
    else {
        return Err(OwnerStopRejection::NotFound);
    };
    if owner.identity != identity {
        return Err(OwnerStopRejection::IdentityChanged);
    }
    if owner.own_product {
        return Err(OwnerStopRejection::OwnProduct);
    }
    if owner.protected {
        return Err(OwnerStopRejection::Protected);
    }
    if owner.service_name.is_some() {
        return Err(OwnerStopRejection::ServiceHosted);
    }
    Ok(owner)
}

/// Revalidate one service-hosted owner from a fresh listing before stopping its service.
///
/// # Errors
///
/// Returns the specific rejection reason when the port is not the recovery port, the service
/// is not listed as an owner, or it is protected/own.
pub fn verify_service_for_stop<'a>(
    owners: &'a [PortOwner],
    port: u16,
    service_name: &str,
) -> Result<&'a PortOwner, OwnerStopRejection> {
    if port != RECOVERY_PORT {
        return Err(OwnerStopRejection::InvalidPort);
    }
    let Some(owner) = owners
        .iter()
        .find(|owner| owner.service_name.as_deref() == Some(service_name))
    else {
        return Err(OwnerStopRejection::NotFound);
    };
    if owner.own_product {
        return Err(OwnerStopRejection::OwnProduct);
    }
    if owner.protected {
        return Err(OwnerStopRejection::Protected);
    }
    Ok(owner)
}

/// Whether `name` is an OS-critical process that must never be stopped directly.
#[must_use]
pub fn is_protected_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        stem,
        "system"
            | "smss"
            | "csrss"
            | "wininit"
            | "services"
            | "lsass"
            | "winlogon"
            | "registry"
            | "memory compression"
            | "secure system"
            | "launchd"
            | "kernel_task"
            | "windowserver"
            | "systemd"
            | "init"
            | "kthreadd"
    )
}

/// Whether `name` belongs to an Ordonnanz product process.
#[must_use]
pub fn is_own_product_process_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("ordonnanz")
}

/// The helper's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// The request was applied.
    Ok,
    /// The TUN device exists; its descriptor was passed out of band.
    Tun(TunInfo),
    /// Helper protocol, version and recovery capabilities.
    HelperStatus(HelperStatusInfo),
    /// Recovery-port owners found in the current listing.
    PortOwners {
        /// Endpoint port; always [`RECOVERY_PORT`].
        port: u16,
        /// Owner entries in deterministic order.
        owners: Vec<PortOwner>,
    },
    /// One verified ordinary port owner was stopped.
    PortOwnerStopped {
        /// Process identifier that was stopped.
        pid: u32,
        /// Base process name that was stopped.
        process_name: String,
    },
    /// One verified service-hosted owner's service was stopped and remembered.
    ServiceStopped {
        /// Service name that was stopped.
        service_name: String,
    },
    /// Recovery-restored services and any failures (service names only).
    ServicesRestored {
        /// Services restored successfully.
        restored: Vec<String>,
        /// Services whose restore failed.
        failed: Vec<String>,
    },
    /// Product-owned state reconciled; labels name the categories cleared.
    Reconciled {
        /// Safe category labels such as `routes`, `dns`, `firewall`, `helper-session`.
        cleared: Vec<String>,
    },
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
                private_direct: true,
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
            Request::HelperStatus,
            Request::ListPortOwners {
                port: RECOVERY_PORT,
            },
            Request::StopPortOwner {
                port: RECOVERY_PORT,
                transport: PortTransport::Udp,
                address: "127.0.0.1:53".to_string(),
                pid: 42,
                identity: "opaque-identity".to_string(),
            },
            Request::StopPortService {
                port: RECOVERY_PORT,
                service_name: "ExampleDns".to_string(),
            },
            Request::RestoreRecoveryServices,
            Request::ReconcileOwnedState,
            Request::FlushDnsCache,
            Request::ResetHelperSession,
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

    fn owner(name: &str, protected: bool, own_product: bool) -> PortOwner {
        PortOwner {
            transport: PortTransport::Udp,
            address: "127.0.0.1:53".to_string(),
            pid: 42,
            process_name: name.to_string(),
            app_label: Some(name.to_string()),
            service_name: None,
            protected,
            own_product,
            identity: "opaque-identity".to_string(),
        }
    }

    #[test]
    fn every_recovery_response_round_trips() {
        let responses = [
            Response::Tun(TunInfo {
                name: "tun0".to_string(),
                mtu: 1420,
            }),
            Response::HelperStatus(HelperStatusInfo::current()),
            Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![owner("example-dns", false, false)],
            },
            Response::PortOwnerStopped {
                pid: 42,
                process_name: "example-dns".to_string(),
            },
            Response::ServiceStopped {
                service_name: "ExampleDns".to_string(),
            },
            Response::ServicesRestored {
                restored: vec!["ExampleDns".to_string()],
                failed: Vec::new(),
            },
            Response::Reconciled {
                cleared: vec!["routes".to_string(), "dns".to_string()],
            },
        ];
        for response in responses {
            let bytes = serde_json::to_vec(&response).expect("encodes");
            assert_eq!(
                serde_json::from_slice::<Response>(&bytes).expect("decodes"),
                response
            );
        }
        let status = HelperStatusInfo::current();
        assert_eq!(status.protocol, PROTOCOL_VERSION);
        assert!(
            status
                .capabilities
                .iter()
                .any(|capability| capability == "port-owner-stop")
        );
    }

    #[test]
    fn recovery_port_and_owner_verification_are_strict() {
        assert!(validate_recovery_port(RECOVERY_PORT).is_ok());
        assert!(validate_recovery_port(80).is_err());

        let ordinary = owner("example-dns", false, false);
        let owners = vec![ordinary.clone()];
        assert_eq!(
            verify_owner_for_stop(
                &owners,
                RECOVERY_PORT,
                PortTransport::Udp,
                "127.0.0.1:53",
                42,
                "opaque-identity"
            )
            .map(|verified| verified.pid),
            Ok(42)
        );
        assert_eq!(
            verify_owner_for_stop(
                &owners,
                RECOVERY_PORT,
                PortTransport::Tcp,
                "127.0.0.1:53",
                42,
                "opaque-identity"
            ),
            Err(OwnerStopRejection::NotFound)
        );
        assert_eq!(
            verify_owner_for_stop(
                &owners,
                RECOVERY_PORT,
                PortTransport::Udp,
                "127.0.0.1:53",
                42,
                "changed-identity"
            ),
            Err(OwnerStopRejection::IdentityChanged)
        );
        assert_eq!(
            verify_owner_for_stop(
                &owners,
                80,
                PortTransport::Udp,
                "127.0.0.1:53",
                42,
                "opaque-identity"
            ),
            Err(OwnerStopRejection::InvalidPort)
        );
        let protected = vec![owner("System", true, false)];
        assert_eq!(
            verify_owner_for_stop(
                &protected,
                RECOVERY_PORT,
                PortTransport::Udp,
                "127.0.0.1:53",
                42,
                "opaque-identity"
            ),
            Err(OwnerStopRejection::Protected)
        );
        let own = vec![owner("ordonnanzd", false, true)];
        assert_eq!(
            verify_owner_for_stop(
                &own,
                RECOVERY_PORT,
                PortTransport::Udp,
                "127.0.0.1:53",
                42,
                "opaque-identity"
            ),
            Err(OwnerStopRejection::OwnProduct)
        );
        let mut service = owner("svchost", false, false);
        service.service_name = Some("ExampleDns".to_string());
        let services = vec![service];
        assert_eq!(
            verify_owner_for_stop(
                &services,
                RECOVERY_PORT,
                PortTransport::Udp,
                "127.0.0.1:53",
                42,
                "opaque-identity"
            ),
            Err(OwnerStopRejection::ServiceHosted)
        );
        assert_eq!(
            verify_service_for_stop(&services, RECOVERY_PORT, "ExampleDns")
                .map(|verified| verified.pid),
            Ok(42)
        );
        assert_eq!(
            verify_service_for_stop(&services, RECOVERY_PORT, "OtherService"),
            Err(OwnerStopRejection::NotFound)
        );
    }

    #[test]
    fn protected_and_own_product_name_classification_is_safe() {
        assert!(is_protected_process_name("System"));
        assert!(is_protected_process_name("lsass.exe"));
        assert!(is_protected_process_name("systemd"));
        assert!(is_protected_process_name("launchd"));
        assert!(!is_protected_process_name("example-dns"));
        assert!(is_own_product_process_name("ordonnanzd"));
        assert!(is_own_product_process_name("Ordonnanz-Helper"));
        assert!(!is_own_product_process_name("example-dns"));
        assert!(!OwnerStopRejection::Protected.detail().is_empty());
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
