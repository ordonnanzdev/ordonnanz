//! Userspace flow termination for the client TUN (smoltcp TCP per ADR-0013, UDP relay per
//! ADR-0018).
//!
//! The engine accepts any TCP destination with smoltcp AnyIP and a configured client
//! subnet, creates a listener for each new SYN tuple, and once the handshake completes
//! dials the target through the configured [`FlowDialer`]. A bounded channel pair bridges
//! each smoltcp socket to the outbound byte stream: upload bytes go to the dialer, remote
//! EOF maps to the outbound writer shutdown (half-close), outbound read EOF maps to a TCP
//! FIN, and dial/IO failures abort the TCP connection. Every flow is accounted in the
//! [`FlowTable`]. The packet loop reports closed flows to its observer, and standalone
//! terminators expose the accounting through [`FlowSummary`].
//!
//! UDP packets are relayed by [`DatagramTerminator`] through a bounded association per
//! five-tuple; replies are rebuilt as checksummed IPv4 or IPv6 UDP packets.
//!
//! Invariants: flow creation is bounded; packets are never truncated; a failed dial never
//! leaves a half-open flow; teardown aborts every dial task and removes every socket; the
//! engine never owns credentials or logs payload bytes.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ordonnanz_core::priority::{PriorityOrder, PriorityStrength, TunPriority};
use ordonnanz_core::{FlowId, Host, Target};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::connector::{OutboundConfig, connect_outbound_udp, connect_pooled};
use crate::datagrams::{DatagramHalves, DatagramTerminator};
use crate::flows::{
    AppFocus, AppRoutePolicy, ArrivalVariation, DownloadPace, FlowKey, FlowTable, FocusSignal,
    ReplyClass, TrafficPriority, Transport,
};
#[cfg(test)]
use crate::outbound::VlessOutboundConfig;
use crate::outbound::{OutboundError, OutboundIo};
use crate::tun::{BoxFuture, TunDevice};

const CHANNEL_CHUNK: usize = 16 * 1024;
const PUMP_CHUNK: usize = 8192;
const CHANNEL_CAPACITY: usize = 32;
const DEFAULT_TCP_BUFFER: usize = 64 * 1024;
const BULK_TCP_BUFFER_MAX: usize = 512 * 1024;
const MAX_BULK_FLOWS: usize = 32;

/// Why a flow terminator refused a packet or configuration.
#[derive(Debug, thiserror::Error)]
pub enum NetstackError {
    /// The TUN device or socket reported an I/O error.
    #[error("netstack I/O error: {0}")]
    Io(#[from] io::Error),
    /// smoltcp refused to create or listen on a socket.
    #[error("TCP listener refused: {0}")]
    Listen(String),
    /// The packet is not a valid IP/TCP frame for the supported subset.
    #[error("malformed IP/TCP packet: {0}")]
    MalformedPacket(String),
    /// The configured subnet or MTU is invalid.
    #[error("invalid netstack configuration: {0}")]
    InvalidConfig(String),
}

/// Outcome class of a per-flow routing decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowOutcome {
    /// The direct outbound was selected.
    Direct,
    /// Any routed outbound other than direct or reject was selected.
    Proxy,
    /// The reject outbound was selected.
    Block,
}

/// Balancer choice made when the flow started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowBalancerDecision {
    /// Group selected by the routing policy.
    pub tag: String,
    /// The member, fallback or unavailable result.
    pub selection: crate::snapshot::BalancerActivity,
}

/// Structured route decision metadata reported before a flow forwards bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRouteInfo {
    /// Group decision, when the policy selected a balancer.
    pub balancer: Option<FlowBalancerDecision>,
    /// Outcome class derived from the selected outbound.
    pub outcome: FlowOutcome,
    /// Selected outbound tag.
    pub outbound: String,
    /// Matched route rule index, when a rule answered.
    pub rule: Option<usize>,
    /// Decision stage (`domain`, `ip`, `final`, etc.).
    pub stage: String,
    /// Resolved or requested destination domain, when known.
    pub domain: Option<String>,
}

/// A pluggable outbound dialer for terminated TCP and UDP flows.
pub trait FlowDialer: Send + Sync {
    /// Optional local DNS hint for scheduling. Never resolve a name on this path.
    fn cached_domain(&self, _ip: std::net::IpAddr) -> Option<String> {
        None
    }

    /// Optional last observed name for download classification. Never resolves.
    fn resolved_domain(&self, _ip: std::net::IpAddr) -> Option<String> {
        None
    }

    /// Dial `target` and return a bidirectional byte stream.
    fn dial(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>>;

    /// Dial `target` while reporting the structured route decision to `observer`.
    ///
    /// Dialers without route-decision knowledge inherit this default and behave like
    /// [`FlowDialer::dial`].
    fn dial_observed(
        &self,
        target: Target,
        _flow_id: u64,
        _key: &FlowKey,
        _observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        self.dial(target)
    }

    /// Open a datagram association to `target`.
    ///
    /// Dialers that do not support datagrams return a clear [`OutboundError::Unsupported`]
    /// and UDP packets are dropped instead of leaking.
    fn open_datagram(
        &self,
        _target: Target,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        Box::pin(async {
            Err(OutboundError::Unsupported(
                "datagram termination is not configured for this dialer".to_string(),
            ))
        })
    }

    /// Open a datagram association while reporting its route decision to `observer`.
    fn open_datagram_observed(
        &self,
        target: Target,
        _flow_id: u64,
        _key: &FlowKey,
        _observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        self.open_datagram(target)
    }
}

/// The outbound dialer for a single validated profile connector.
#[derive(Debug, Clone)]
pub struct ProfileDialer {
    pool: crate::outbound::XhttpPool,
    config: OutboundConfig,
    domains: Option<Arc<crate::domain_cache::DomainCache>>,
}

impl ProfileDialer {
    /// Build a dialer from a parsed outbound configuration.
    pub fn new(config: impl Into<OutboundConfig>) -> Self {
        Self {
            pool: Default::default(),
            config: config.into(),
            domains: None,
        }
    }

    /// Use the session resolver's observations for scheduling only.
    pub fn with_domains(mut self, domains: Arc<crate::domain_cache::DomainCache>) -> Self {
        self.domains = Some(domains);
        self
    }
}

impl FlowDialer for ProfileDialer {
    fn cached_domain(&self, ip: IpAddr) -> Option<String> {
        self.domains.as_ref()?.scheduling_hint(ip)
    }

    fn resolved_domain(&self, ip: IpAddr) -> Option<String> {
        self.domains.as_ref()?.lookup(ip)
    }

    fn dial(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        let config = self.config.clone();
        let pool = self.pool.clone();
        Box::pin(async move { connect_pooled(&config, target, &pool, 0, "profile").await })
    }

    fn dial_observed(
        &self,
        target: Target,
        flow_id: u64,
        key: &FlowKey,
        observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        observer.decided(flow_id, key, &profile_proxy_decision());
        self.dial(target)
    }

    fn open_datagram(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        let config = self.config.clone();
        Box::pin(async move { Ok(connect_outbound_udp(&config, target).await?.into_halves()) })
    }

    fn open_datagram_observed(
        &self,
        target: Target,
        flow_id: u64,
        key: &FlowKey,
        observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        observer.decided(flow_id, key, &profile_proxy_decision());
        self.open_datagram(target)
    }
}

/// Structured route decision for every flow carried by [`ProfileDialer`].
fn profile_proxy_decision() -> FlowRouteInfo {
    FlowRouteInfo {
        balancer: None,
        outcome: FlowOutcome::Proxy,
        outbound: "vless".to_string(),
        rule: None,
        stage: "final".to_string(),
        domain: None,
    }
}

/// TCP termination tuning.
#[derive(Debug, Clone)]
pub struct NetstackConfig {
    /// Address configured on the TUN interface (for example `10.0.0.1`).
    pub local_ipv4: Ipv4Addr,
    /// IPv4 subnet prefix length (for example `/24`).
    pub local_prefix: u8,
    /// IPv6 address configured on the TUN interface (for example `fd00::1`).
    pub local_ipv6: Ipv6Addr,
    /// IPv6 subnet prefix length (for example `/64`).
    pub local_prefix_v6: u8,
    /// Interface MTU.
    pub mtu: usize,
    /// Normal per-protocol flow budget. TCP bursts use smaller rings.
    /// Gaming has bounded extra slots. UDP can replace unprotected associations.
    pub max_flows: usize,
    /// Per-socket receive and transmit ring size.
    pub tcp_buffer: usize,
    /// Base queued chunks per direction. Sustained downloads may borrow extra slots.
    pub tcp_queue_chunks: usize,
    /// Adjust burst capacity and segment detection using observed inter-arrival variation.
    pub adaptive_jitter: bool,
    /// Shared TCP download overflow budget in MiB. Zero disables borrowing.
    pub stream_buffer_mib: usize,
    /// Per-session TUN reply scheduling and transfer order.
    pub priority: TunPriority,
    /// Timer interval for TUN maintenance. Incoming packets and ready replies also wake the loop.
    pub poll_interval_ms: u64,
    /// Idle lifetime in seconds before a UDP association is torn down.
    pub udp_idle_secs: u64,
}

impl Default for NetstackConfig {
    fn default() -> Self {
        Self {
            local_ipv4: Ipv4Addr::new(10, 0, 0, 1),
            local_prefix: 24,
            local_ipv6: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            local_prefix_v6: 64,
            mtu: 1420,
            max_flows: 1024,
            tcp_buffer: DEFAULT_TCP_BUFFER,
            tcp_queue_chunks: CHANNEL_CAPACITY,
            adaptive_jitter: true,
            stream_buffer_mib: 4,
            priority: TunPriority::default(),
            poll_interval_ms: 10,
            udp_idle_secs: 60,
        }
    }
}

/// Accounting reported when a TCP flow is reaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSummary {
    /// Flow identifier from the shared flow table.
    pub id: FlowId,
    /// The five-tuple (source is the local TUN client, destination is the target).
    pub key: FlowKey,
    /// Bytes read from the local client and sent toward the outbound.
    pub bytes_up: u64,
    /// Bytes received from the outbound and sent to the local client.
    pub bytes_down: u64,
}

/// Admission under pressure is separate from packet scheduling.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admission {
    /// No access to extra slots.
    Ordinary,
    /// Recognized launchers and chat clients share the first half.
    Application,
    /// Priority games may use the entire reserve.
    Game,
}

pub(crate) fn reserve_size(base: usize) -> usize {
    base.div_ceil(32).clamp(2, 32)
}

impl Admission {
    pub(crate) fn extra(self, base: usize) -> usize {
        match self {
            Self::Ordinary => 0,
            Self::Application => reserve_size(base) / 2,
            Self::Game => reserve_size(base),
        }
    }
}

struct PendingOwner {
    started: std::time::Instant,
    receiver: tokio::sync::oneshot::Receiver<Admission>,
    packets: Vec<Vec<u8>>,
}

/// Keep the first SYN or a small UDP burst while the OS identifies a socket.
/// No socket buffers, outbound dials or flow records until admission.
#[derive(Default)]
pub(crate) struct AdmissionQueue(HashMap<FlowKey, PendingOwner>);

impl AdmissionQueue {
    pub(crate) fn defer(
        &mut self,
        observer: Option<&dyn FlowObserver>,
        key: &FlowKey,
        packet: &[u8],
    ) -> bool {
        if let Some(waiting) = self.0.get_mut(key) {
            if key.transport == Transport::Udp && waiting.packets.len() < 4 {
                waiting.packets.push(packet.to_vec());
            }
            return true;
        }
        if self.0.len() >= 32 {
            return false;
        }
        let Some(receiver) = observer.and_then(|o| o.admission(key)) else {
            return false;
        };
        self.0.insert(
            key.clone(),
            PendingOwner {
                started: std::time::Instant::now(),
                receiver,
                packets: vec![packet.to_vec()],
            },
        );
        true
    }

    pub(crate) fn ready(&mut self) -> Vec<(FlowKey, Admission, Vec<Vec<u8>>)> {
        use tokio::sync::oneshot::error::TryRecvError;
        let mut ready = Vec::new();
        self.0.retain(|key, pending| {
            if pending.started.elapsed() > Duration::from_millis(250) {
                return false;
            }
            match pending.receiver.try_recv() {
                Ok(class) => ready.push((key.clone(), class, std::mem::take(&mut pending.packets))),
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Closed) => {}
            }
            false
        });
        ready
    }

    pub(crate) fn contains(&self, key: &FlowKey) -> bool {
        self.0.contains_key(key)
    }
}

/// Receives bounded flow lifecycle callbacks for tracing without payload access.
///
/// TCP flow ids are the shared raw `FlowId` values; UDP ids set the high bit so TCP and
/// UDP spans cannot collide in one flow loop. Callbacks must not block for long or retain
/// payload data.
pub trait FlowObserver: Send + Sync {
    /// Optional application scheduling signal. This never selects an outbound.
    fn app_focus(&self, _id: u64) -> Option<Arc<FocusSignal>> {
        None
    }
    /// Nonblocking owner lookup for a new tuple when ordinary slots are full.
    fn admission(&self, _key: &FlowKey) -> Option<tokio::sync::oneshot::Receiver<Admission>> {
        None
    }
    /// Recheck a quiet UDP owner without blocking. The inner value is true for
    /// the original owner, false for a missing or replaced socket, None on lookup error.
    fn udp_owner_present(&self, _id: u64) -> Option<tokio::sync::oneshot::Receiver<Option<bool>>> {
        None
    }
    /// Live UDP eviction protection, independent of packet priority.
    fn udp_protection(
        &self,
        _id: u64,
        _class: Admission,
    ) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        None
    }
    /// Per-flow ownership signal. None inside the channel means lookup is pending.
    fn gaming(&self, _id: u64) -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
        None
    }
    /// Optional per-association hint for small, bidirectional chat datagrams.
    fn interactive_udp(&self, _id: u64) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        None
    }
    /// Per-flow user-defined app route preference. `None` while attribution is pending.
    fn app_route(&self, _id: u64) -> Option<tokio::sync::watch::Receiver<Option<AppRoutePolicy>>> {
        None
    }
    /// User-controlled priority for detected traffic types in Other.
    fn traffic_priority(&self) -> TrafficPriority {
        TrafficPriority::default()
    }
    /// Subscribe for route selection only while game mode is enabled.
    fn game_route(&self, id: u64) -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
        self.gaming(id)
    }
    /// Optional temporary download filter for unambiguous DNS names.
    fn block_background(&self, _host: &str) -> bool {
        false
    }

    /// A new flow was admitted.
    fn opened(&self, flow_id: u64, key: &FlowKey);
    /// The outbound dial for an admitted flow completed successfully.
    fn dialed(&self, _flow_id: u64, _key: &FlowKey) {}
    /// The outbound dial for an admitted flow failed with a short error.
    fn dial_failed(&self, _flow_id: u64, _key: &FlowKey, _error: &str) {}
    /// Structured route decision for an admitted flow, before it forwards bytes.
    fn decided(&self, _flow_id: u64, _key: &FlowKey, _route: &FlowRouteInfo) {}
    /// Incremental byte deltas observed while the flow is still active.
    fn metered(&self, _flow_id: u64, _key: &FlowKey, _bytes_up: u64, _bytes_down: u64) {}
    /// A flow ended with its byte counters and a short close reason.
    fn closed(&self, flow_id: u64, key: &FlowKey, bytes_up: u64, bytes_down: u64, reason: &str);
}

enum UploadMsg {
    Data(Vec<u8>),
    Finish,
}

enum DownloadMsg {
    Data(
        Vec<u8>,
        Option<OwnedSemaphorePermit>,
        crate::traffic::ResponseWindow,
    ),
    Finished,
    Failed(String),
}

struct FlowEntry {
    id: FlowId,
    socket: SocketHandle,
    ack_delay: Option<smoltcp::time::Duration>,
    target: Target,
    dial_started: bool,
    upload_tx: Option<mpsc::Sender<UploadMsg>>,
    download_rx: Option<mpsc::Receiver<DownloadMsg>>,
    pending_download: Option<(Vec<u8>, usize)>,
    gaming: Option<tokio::sync::watch::Receiver<Option<bool>>>,
    game_batch: bool,
    bulk: bool,
    focus: Option<Arc<FocusSignal>>,
    focus_batch: AppFocus,
    pace: DownloadPace,
    upload_finished: bool,
    upload_finish_sent: bool,
    download_finished: bool,
    download_close_sent: bool,
    failed: bool,
    bytes_up: u64,
    bytes_down: u64,
    task: Option<JoinHandle<()>>,
}

struct IpDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for IpDevice {
    type RxToken<'a>
        = IpRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = IpTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((IpRxToken { packet }, IpTxToken { device: self }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(IpTxToken { device: self })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

struct IpRxToken {
    packet: Vec<u8>,
}

impl RxToken for IpRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

struct IpTxToken<'a> {
    device: &'a mut IpDevice,
}

impl TxToken for IpTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0_u8; len];
        let result = f(&mut buffer);
        if len <= self.device.mtu {
            self.device.tx.push_back(buffer);
        }
        result
    }
}

#[derive(Debug, Clone, Copy)]
struct TcpHeader {
    client: SocketAddr,
    target: SocketAddr,
    syn: bool,
    ack: bool,
}

/// One smoltcp-backed TCP terminator driving flows to a [`FlowDialer`].
pub struct TcpTerminator {
    iface: Interface,
    device: IpDevice,
    sockets: SocketSet<'static>,
    flows: HashMap<FlowKey, FlowEntry>,
    table: FlowTable,
    ordinary_limit: usize,
    pending: AdmissionQueue,
    completed: Option<Vec<FlowSummary>>,
    dialer: Arc<dyn FlowDialer>,
    config: NetstackConfig,
    observer: Option<Arc<dyn FlowObserver>>,
    reply_ready: Option<Arc<Notify>>,
    download_pool: Arc<Semaphore>,
    started: std::time::Instant,
    shutting_down: bool,
}

impl TcpTerminator {
    /// Build a terminator with the given dialer and tuning.
    ///
    /// # Errors
    ///
    /// Returns [`NetstackError::InvalidConfig`] for a zero MTU, invalid prefix or zero flow
    /// limit, or [`NetstackError::Listen`] when smoltcp rejects the interface addresses.
    pub fn new(dialer: Arc<dyn FlowDialer>, config: NetstackConfig) -> Result<Self, NetstackError> {
        if config.mtu < 576 || config.mtu > 9216 {
            return Err(NetstackError::InvalidConfig(format!(
                "MTU {} is outside 576..=9216",
                config.mtu
            )));
        }
        if config.local_prefix > 32 {
            return Err(NetstackError::InvalidConfig(format!(
                "IPv4 prefix {} is greater than 32",
                config.local_prefix
            )));
        }
        if config.local_prefix_v6 > 128 {
            return Err(NetstackError::InvalidConfig(format!(
                "IPv6 prefix {} is greater than 128",
                config.local_prefix_v6
            )));
        }
        if !(1..=CHANNEL_CAPACITY).contains(&config.tcp_queue_chunks)
            || !(5..=20).contains(&config.poll_interval_ms)
        {
            return Err(NetstackError::InvalidConfig(
                "TCP queue must hold 1 to 32 chunks and poll interval must be 5 to 20 ms"
                    .to_string(),
            ));
        }
        if !config.priority.is_valid() {
            return Err(NetstackError::InvalidConfig(
                "Normal traffic interval must be 1, 2 or 4 packets".to_string(),
            ));
        }
        if !matches!(config.stream_buffer_mib, 0 | 1 | 4 | 8 | 16) {
            return Err(NetstackError::InvalidConfig(
                "Stream buffer must be 0, 1, 4, 8 or 16 MiB".to_string(),
            ));
        }
        if config.max_flows == 0 {
            return Err(NetstackError::InvalidConfig(
                "max_flows must be greater than zero".to_string(),
            ));
        }
        let mut device = IpDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: config.mtu,
        };
        let mut iface_config = IfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = 0x9e37_79b9_7f4a_7c15;
        let mut iface = Interface::new(iface_config, &mut device, SmolInstant::from_millis(0));
        let octets = config.local_ipv4.octets();
        let mut address_error = None;
        iface.update_ip_addrs(|addresses| {
            if addresses
                .push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(octets[0], octets[1], octets[2], octets[3])),
                    config.local_prefix,
                ))
                .is_err()
            {
                address_error = Some("could not add the configured local IPv4 address".to_string());
            }
            if addresses
                .push(IpCidr::new(
                    IpAddress::Ipv6(config.local_ipv6),
                    config.local_prefix_v6,
                ))
                .is_err()
            {
                address_error = Some("could not add the configured local IPv6 address".to_string());
            }
        });
        if let Some(message) = address_error {
            return Err(NetstackError::Listen(message));
        }
        let local_addr = Ipv4Address::new(octets[0], octets[1], octets[2], octets[3]);
        iface
            .routes_mut()
            .add_default_ipv4_route(local_addr)
            .map_err(|error| NetstackError::Listen(error.to_string()))?;
        iface
            .routes_mut()
            .add_default_ipv6_route(config.local_ipv6)
            .map_err(|error| NetstackError::Listen(error.to_string()))?;
        iface.set_any_ip(true);
        let sockets = SocketSet::new(Vec::new());
        // One extra compact connection per four normal flows during bursts.
        let ordinary_limit = config
            .max_flows
            .saturating_add(config.max_flows.div_ceil(4));
        let table = FlowTable::new(ordinary_limit.saturating_add(reserve_size(config.max_flows)));
        Ok(Self {
            iface,
            device,
            sockets,
            flows: HashMap::new(),
            table,
            ordinary_limit,
            pending: AdmissionQueue::default(),
            completed: Some(Vec::new()),
            dialer,
            download_pool: Arc::new(Semaphore::new(
                config.stream_buffer_mib * 1024 * 1024 / PUMP_CHUNK,
            )),
            config,
            observer: None,
            reply_ready: None,

            started: std::time::Instant::now(),
            shutting_down: false,
        })
    }

    fn for_tun(
        dialer: Arc<dyn FlowDialer>,
        config: NetstackConfig,
        reply_ready: Arc<Notify>,
    ) -> Result<Self, NetstackError> {
        let mut engine = Self::new(dialer, config)?;
        engine.reply_ready = Some(reply_ready);
        // The packet loop runs for the entire connection and reports closures via its observer.
        engine.completed = None;
        Ok(engine)
    }

    /// Attach a lifecycle observer for tracing; callbacks fire for flows admitted after this.
    pub fn with_observer(mut self, observer: Arc<dyn FlowObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Number of live flows (including ones still handshaking or closing).
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Take the summaries of flows that ended since the last call.
    pub fn take_completed(&mut self) -> Vec<FlowSummary> {
        self.completed
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Feed one IP packet from the TUN device into the engine.
    ///
    /// # Errors
    ///
    /// Returns [`NetstackError::Listen`] when a new SYN cannot allocate a listening socket,
    /// or [`NetstackError::MalformedPacket`] only for an internal invariant failure.
    pub fn ingress_packet(&mut self, packet: &[u8]) -> Result<(), NetstackError> {
        if self.shutting_down || packet.is_empty() {
            return Ok(());
        }
        // The separate datagram terminator owns UDP. Feeding it to the TCP-only
        // interface too produces ICMP protocol-unreachable replies on a real TUN.
        if matches!(
            (packet[0] >> 4, packet.get(9), packet.get(6)),
            (4, Some(17), _) | (6, _, Some(17))
        ) {
            return Ok(());
        }
        if let Some(header) = parse_tcp_header(packet) {
            if header.syn && !header.ack {
                let key = FlowKey::new(Transport::Tcp, header.client, header.target);
                if !self.flows.contains_key(&key) {
                    if self.flows.len() >= self.ordinary_limit || self.pending.contains(&key) {
                        if self.flows.len() < self.table.capacity()
                            && packet.len() <= self.config.mtu
                        {
                            self.pending.defer(self.observer.as_deref(), &key, packet);
                        }
                        // Unidentified peers can retry without resetting any established stream.
                        return Ok(());
                    }
                    self.create_listener(&key, header.target)?;
                }
            }
        }
        self.device.rx.push_back(packet.to_vec());
        Ok(())
    }

    fn create_listener(&mut self, key: &FlowKey, target: SocketAddr) -> Result<(), NetstackError> {
        let host = self.dialer.resolved_domain(target.ip());
        let bulk = host.as_deref().is_some_and(crate::traffic::bulk_host)
            && self.flows.values().filter(|flow| flow.bulk).count() < MAX_BULK_FLOWS;
        let ring = if self.flows.len() >= self.config.max_flows {
            self.config.tcp_buffer.min(16 * 1024)
        } else if bulk {
            bulk_tcp_buffer(self.config.tcp_buffer)
        } else {
            self.config.tcp_buffer
        };
        let rx = tcp::SocketBuffer::new(vec![0_u8; ring]);
        let tx = tcp::SocketBuffer::new(vec![0_u8; ring]);
        let mut socket = TcpSocket::new(rx, tx);
        socket.set_nagle_enabled(false);
        socket
            .listen(IpListenEndpoint {
                addr: Some(IpAddress::from(target.ip())),
                port: target.port(),
            })
            .map_err(|error| NetstackError::Listen(error.to_string()))?;
        let ack_delay = socket.ack_delay();
        let handle = self.sockets.add(socket);
        let flow = self.table.get_or_insert(key.clone());
        let host = match target.ip() {
            IpAddr::V4(address) => Host::Ipv4(address),
            IpAddr::V6(address) => Host::Ipv6(address),
        };
        let target = Target::new(host, target.port());
        let gaming = self.observer.as_ref().and_then(|observer| {
            observer.opened(flow.id.as_u64(), key);
            observer.gaming(flow.id.as_u64())
        });
        self.flows.insert(
            key.clone(),
            FlowEntry {
                id: flow.id,
                socket: handle,
                ack_delay,
                target,
                dial_started: false,
                upload_tx: None,
                download_rx: None,
                pending_download: None,
                focus: self
                    .observer
                    .as_ref()
                    .and_then(|o| o.app_focus(flow.id.as_u64())),
                focus_batch: AppFocus::Standard,
                game_batch: gaming.as_ref().is_some_and(|rx| *rx.borrow() == Some(true)),
                bulk,
                gaming,
                pace: DownloadPace::default(),
                upload_finished: false,
                upload_finish_sent: false,
                download_finished: false,
                download_close_sent: false,
                failed: false,
                bytes_up: 0,
                bytes_down: 0,
                task: None,
            },
        );

        Ok(())
    }

    /// Poll the engine, bridge ready data and return outgoing IP packets to write to TUN.
    pub fn poll(&mut self) -> Vec<Vec<u8>> {
        let now_ms = self.started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        self.poll_at(now_ms)
    }

    /// Deterministic poll at an explicit monotonic millisecond timestamp.
    pub fn poll_at(&mut self, now_ms: i64) -> Vec<Vec<u8>> {
        if self.shutting_down {
            return Vec::new();
        }
        for (key, class, packets) in self.pending.ready() {
            let limit = self
                .ordinary_limit
                .saturating_add(class.extra(self.config.max_flows));
            if self.flows.len() < limit
                && !self.flows.contains_key(&key)
                && self.create_listener(&key, key.destination).is_ok()
            {
                self.device.rx.extend(packets);
            }
        }
        let now = SmolInstant::from_millis(now_ms);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.pump_flows();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.pump_flows();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.reap_flows();
        self.device.tx.drain(..).collect()
    }

    fn reply_class(&self, packet: &[u8], now: std::time::Instant) -> ReplyClass {
        let Some(reply) = parse_tcp_header(packet) else {
            return ReplyClass::Normal;
        };
        let key = FlowKey::new(Transport::Tcp, reply.target, reply.client);
        self.flows.get(&key).map_or(ReplyClass::Normal, |entry| {
            if entry.game_batch {
                ReplyClass::Gaming
            } else {
                entry.pace.focused_reply(now, entry.focus_batch)
            }
        })
    }

    fn pump_flows(&mut self) {
        let dialer = &self.dialer;
        let observer = &self.observer;
        for (key, flow) in &mut self.flows {
            flow.focus_batch = flow
                .focus
                .as_ref()
                .map_or(AppFocus::Standard, |hint| hint.get());
            // Keep every packet of this flow in the same FIFO throughout a poll.
            if let Some(rx) = &mut flow.gaming {
                if rx.has_changed().unwrap_or(true) {
                    flow.game_batch = *rx.borrow_and_update() == Some(true);
                }
            }
            let socket = self.sockets.get_mut::<TcpSocket>(flow.socket);
            let delay = if flow.game_batch {
                None
            } else {
                flow.ack_delay
            };
            if socket.ack_delay() != delay {
                socket.set_ack_delay(delay);
            }
            let state = socket.state();
            if matches!(state, tcp::State::Listen | tcp::State::SynReceived) {
                continue;
            }
            if !flow.dial_started {
                flow.dial_started = true;
                let download_host = dialer
                    .resolved_domain(key.destination.ip())
                    .as_deref()
                    .is_some_and(crate::traffic::download_host);
                let bulk_host = dialer
                    .resolved_domain(key.destination.ip())
                    .as_deref()
                    .is_some_and(crate::traffic::bulk_host);
                flow.pace = DownloadPace::new(self.config.adaptive_jitter)
                    .with_domain(dialer.cached_domain(key.destination.ip()))
                    .with_download_host(download_host);
                flow.bulk |= bulk_host;
                let upload_depth = if flow.bulk {
                    (self.config.tcp_queue_chunks.saturating_mul(2)).min(64)
                } else {
                    self.config.tcp_queue_chunks
                };
                let (upload_tx, upload_rx) = mpsc::channel(upload_depth);
                let depth = self.config.tcp_queue_chunks;
                let capacity = if self.config.stream_buffer_mib == 0 {
                    depth
                } else if flow.bulk {
                    4 * depth
                } else if self.config.adaptive_jitter {
                    3 * depth
                } else {
                    2 * depth
                };
                let (download_tx, download_rx) = mpsc::channel(capacity);
                flow.upload_tx = Some(upload_tx);
                flow.download_rx = Some(download_rx);
                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                    flow.failed = true;
                    socket.abort();
                    continue;
                };
                let future = match observer {
                    Some(observer) => {
                        dialer.dial_observed(flow.target.clone(), flow.id.as_u64(), key, observer)
                    }
                    None => dialer.dial(flow.target.clone()),
                };
                flow.task = Some(handle.spawn(run_outbound(
                    future,
                    upload_rx,
                    DownloadQueue {
                        sender: download_tx,
                        base: depth,
                        bulk: flow.bulk,
                        adaptive: self.config.adaptive_jitter,
                        upload_first: self.config.priority.order.upload_first(),
                        pool: self.download_pool.clone(),
                    },
                    self.reply_ready.clone(),
                    self.observer.clone(),
                    flow.id.as_u64(),
                    key.clone(),
                )));
            }

            // Reserve before consuming TCP bytes so a slow writer closes the receive window.
            if !flow.upload_finished {
                if socket.may_recv() {
                    while socket.can_recv() {
                        let Some(tx) = &flow.upload_tx else { break };
                        let permit = match tx.try_reserve() {
                            Ok(permit) => permit,
                            Err(mpsc::error::TrySendError::Full(_)) => break,
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                flow.failed = true;
                                socket.abort();
                                break;
                            }
                        };
                        let mut chunk = vec![0; socket.recv_queue().min(CHANNEL_CHUNK)];
                        let Ok(read) = socket.recv_slice(&mut chunk) else {
                            break;
                        };
                        if read == 0 {
                            break;
                        }
                        chunk.truncate(read);
                        flow.pace.request(std::time::Instant::now(), read);
                        permit.send(UploadMsg::Data(chunk));
                        let delta = read as u64;
                        flow.bytes_up = flow.bytes_up.saturating_add(delta);
                        if let Some(observer) = observer {
                            observer.metered(flow.id.as_u64(), key, delta, 0);
                        }
                    }
                } else if matches!(
                    state,
                    tcp::State::CloseWait
                        | tcp::State::Closing
                        | tcp::State::LastAck
                        | tcp::State::Closed
                        | tcp::State::TimeWait
                ) {
                    flow.upload_finished = true;
                }
            }
            if flow.failed {
                continue;
            }
            if flow.upload_finished && !flow.upload_finish_sent {
                if let Some(tx) = &flow.upload_tx {
                    match tx.try_send(UploadMsg::Finish) {
                        Ok(()) => flow.upload_finish_sent = true,
                        Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => flow.upload_finish_sent = true,
                    }
                }
            }

            // Keep at most one partially written chunk. Leave the rest in the bounded
            // channel so a stalled TCP peer also pauses reads from the outbound stream.
            while let Some(rx) = flow.download_rx.as_mut() {
                if flow.pending_download.is_none() {
                    match rx.try_recv() {
                        Ok(DownloadMsg::Data(chunk, credit, limit)) => {
                            if limit.end > 0 || limit.explicit_type {
                                flow.pace.response(limit);
                            }
                            drop(credit);
                            flow.pending_download = Some((chunk, 0));
                        }
                        Ok(DownloadMsg::Finished)
                        | Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.download_finished = true;
                            flow.download_rx = None;
                            break;
                        }
                        Ok(DownloadMsg::Failed(_reason)) => {
                            flow.failed = true;
                            socket.abort();
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
                let Some((chunk, offset)) = &mut flow.pending_download else {
                    break;
                };
                if !socket.can_send() {
                    break;
                }
                let Ok(sent) = socket.send_slice(&chunk[*offset..]) else {
                    break;
                };
                if sent == 0 {
                    break;
                }
                *offset += sent;
                if *offset == chunk.len() {
                    flow.pending_download = None;
                }
                let delta = sent as u64;
                flow.pace.record(std::time::Instant::now(), delta);
                flow.bytes_down = flow.bytes_down.saturating_add(delta);
                if let Some(observer) = observer {
                    observer.metered(flow.id.as_u64(), key, 0, delta);
                }
            }
            if flow.download_finished && !flow.download_close_sent && socket.may_send() {
                socket.close();
                flow.download_close_sent = true;
            }
        }
    }

    fn reap_flows(&mut self) {
        let dead: Vec<FlowKey> = self
            .flows
            .iter()
            .filter_map(|(key, flow)| {
                let socket = self.sockets.get::<TcpSocket>(flow.socket);
                (flow.failed
                    || !flow.dial_started
                    || matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait))
                .then(|| key.clone())
            })
            .filter(|key| {
                let flow = match self.flows.get(key) {
                    Some(flow) => flow,
                    None => return false,
                };
                if flow.failed {
                    return true;
                }
                let socket = self.sockets.get::<TcpSocket>(flow.socket);
                matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait)
            })
            .collect();
        for key in dead {
            let Some(flow) = self.flows.remove(&key) else {
                continue;
            };
            if let Some(task) = flow.task {
                task.abort();
            }
            let _ = self.sockets.remove(flow.socket);
            self.table.remove(&key);
            if let Some(observer) = &self.observer {
                let reason = if flow.failed { "error" } else { "eof" };
                observer.closed(
                    flow.id.as_u64(),
                    &key,
                    flow.bytes_up,
                    flow.bytes_down,
                    reason,
                );
            }
            if let Some(completed) = &mut self.completed {
                completed.push(FlowSummary {
                    id: flow.id,
                    key,
                    bytes_up: flow.bytes_up,
                    bytes_down: flow.bytes_down,
                });
            }
        }
    }

    /// Abort every live flow and drop all tasks; after this the engine accepts no packets.
    pub fn shutdown(&mut self) {
        self.shutting_down = true;
        let flows: Vec<(FlowKey, FlowEntry)> = self.flows.drain().collect();
        for (key, flow) in flows {
            if let Some(observer) = &self.observer {
                observer.closed(
                    flow.id.as_u64(),
                    &key,
                    flow.bytes_up,
                    flow.bytes_down,
                    "shutdown",
                );
            }
            if let Some(task) = flow.task {
                task.abort();
            }
            let _ = self.sockets.remove(flow.socket);
        }
        self.pending = AdmissionQueue::default();
        self.table = FlowTable::new(self.table.capacity());
        self.device.rx.clear();
        self.device.tx.clear();
    }
}

impl Drop for TcpTerminator {
    fn drop(&mut self) {
        if !self.shutting_down {
            self.shutdown();
        }
    }
}

/// Run the daemon flow loop over a TUN device until the device closes.
///
/// # Errors
///
/// Returns [`NetstackError`] when the engine cannot be built or the TUN device fails.
pub async fn run_flow_loop<D: TunDevice>(
    tun: D,
    dialer: Arc<dyn FlowDialer>,
    config: NetstackConfig,
) -> Result<(), NetstackError> {
    run_flow_loop_inner(tun, dialer, config, None).await
}

/// Run the daemon flow loop while reporting TCP and UDP flow lifecycle events to an
/// observer for bounded tracing.
///
/// # Errors
///
/// Returns [`NetstackError`] when the engine cannot be built or the TUN device fails.
pub async fn run_flow_loop_with_observer<D: TunDevice>(
    tun: D,
    dialer: Arc<dyn FlowDialer>,
    config: NetstackConfig,
    observer: Arc<dyn FlowObserver>,
) -> Result<(), NetstackError> {
    run_flow_loop_inner(tun, dialer, config, Some(observer)).await
}

async fn run_flow_loop_inner<D: TunDevice>(
    mut tun: D,
    dialer: Arc<dyn FlowDialer>,
    config: NetstackConfig,
    observer: Option<Arc<dyn FlowObserver>>,
) -> Result<(), NetstackError> {
    let mut max_transmission_unit = config.mtu.max(2048);
    if tun.mtu() > 0 {
        max_transmission_unit = max_transmission_unit.max(tun.mtu());
    }
    let reply_ready = Arc::new(Notify::new());
    let mut engine = TcpTerminator::for_tun(
        Arc::clone(&dialer),
        config.clone(),
        Arc::clone(&reply_ready),
    )?;
    if let Some(observer) = &observer {
        engine = engine.with_observer(Arc::clone(observer));
    }
    let mut datagrams = DatagramTerminator::new(
        dialer,
        config.mtu,
        config.max_flows,
        Duration::from_secs(config.udp_idle_secs),
    )
    .map_err(NetstackError::InvalidConfig)?
    .with_adaptive_jitter(config.adaptive_jitter)
    .with_upload_first(config.priority.order.upload_first())
    .with_reply_notification(Arc::clone(&reply_ready));
    if let Some(observer) = &observer {
        datagrams = datagrams.with_observer(Arc::clone(observer));
    }
    let mut buffer = vec![0_u8; max_transmission_unit];
    let mut tick = tokio::time::interval(Duration::from_millis(config.poll_interval_ms));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            result = tun.read_packet(&mut buffer) => {
                let read = result?;
                if read == 0 {
                    break;
                }
                let packet = &buffer[..read];
                engine.ingress_packet(packet)?;
                datagrams.ingress_packet(packet);
            }
            _ = reply_ready.notified() => {}
            _ = tick.tick() => {}
        }
        let tcp = engine.poll();
        let udp = datagrams.poll();
        if udp.is_empty() && (tcp.len() < 2 || engine.active_flows() <= 1) {
            for packet in tcp {
                tun.write_packet(&packet).await?;
            }
            continue;
        }
        if tcp.is_empty() && (udp.len() < 2 || datagrams.active_flows() <= 1) {
            for packet in udp {
                tun.write_packet(&packet).await?;
            }
            continue;
        }
        let traffic = observer
            .as_ref()
            .map_or(TrafficPriority::default(), |observer| {
                observer.traffic_priority()
            });
        let mut replies = ReplyBatch::new(config.priority, traffic);
        let now = std::time::Instant::now();
        for packet in udp {
            replies.push(datagrams.reply_class(&packet, now), packet);
        }
        replies.add_tcp(&engine, tcp);
        for packet in replies {
            tun.write_packet(&packet).await?;
        }
    }
    engine.shutdown();
    datagrams.shutdown();
    Ok(())
}

// Keep each flow in one FIFO per poll. Empty classes consume no turns.
struct ReplyBatch {
    games: VecDeque<Vec<u8>>,
    chat: VecDeque<Vec<u8>>,
    chat_served: bool,
    game_run: u8,
    order: [ReplyClass; 3],
    queues: [VecDeque<Vec<u8>>; 3],
    downloads_first: VecDeque<Vec<u8>>,
    download_run: u8,
    traffic: TrafficPriority,
    normal: VecDeque<Vec<u8>>,
    policy: TunPriority,
    first_run: u8,
    second_run: u8,
    priority_run: u8,
    cursor: usize,
}

#[cfg(test)]
impl Default for ReplyBatch {
    fn default() -> Self {
        Self::new(TunPriority::default(), TrafficPriority::default())
    }
}

impl ReplyBatch {
    fn new(policy: TunPriority, traffic: TrafficPriority) -> Self {
        use ReplyClass::{Download, Playback, Upload};
        let order = match policy.order {
            PriorityOrder::PlaybackUploadDownload => [Playback, Upload, Download],
            PriorityOrder::PlaybackDownloadUpload => [Playback, Download, Upload],
            PriorityOrder::UploadPlaybackDownload => [Upload, Playback, Download],
            PriorityOrder::UploadDownloadPlayback => [Upload, Download, Playback],
            PriorityOrder::DownloadPlaybackUpload => [Download, Playback, Upload],
            PriorityOrder::DownloadUploadPlayback => [Download, Upload, Playback],
        };
        Self {
            order,
            queues: Default::default(),
            games: VecDeque::new(),
            chat: VecDeque::new(),
            chat_served: false,
            game_run: 0,
            downloads_first: VecDeque::new(),
            download_run: 0,
            traffic,
            normal: VecDeque::new(),
            policy,
            first_run: 0,
            second_run: 0,
            priority_run: 0,
            cursor: 0,
        }
    }

    fn add_tcp(&mut self, engine: &TcpTerminator, packets: Vec<Vec<u8>>) {
        let now = std::time::Instant::now();
        for packet in packets {
            self.push(engine.reply_class(&packet, now), packet);
        }
    }

    fn push_rank(&mut self, packet: Vec<u8>, class: ReplyClass) {
        if let Some(rank) = self.order.iter().position(|candidate| *candidate == class) {
            self.queues[rank].push_back(packet);
        } else {
            self.normal.push_back(packet);
        }
    }

    fn push(&mut self, class: ReplyClass, packet: Vec<u8>) {
        match class {
            ReplyClass::Gaming => self.games.push_back(packet),
            ReplyClass::Interactive => self.chat.push_back(packet),
            ReplyClass::Download if self.traffic.downloads_over_apps && self.traffic.downloads => {
                self.downloads_first.push_back(packet);
            }
            ReplyClass::Download if self.traffic.downloads => {
                self.push_rank(packet, ReplyClass::Download);
            }
            ReplyClass::Download => self.normal.push_back(packet),
            ReplyClass::Video if self.traffic.video => {
                self.push_rank(packet, ReplyClass::Playback);
            }
            ReplyClass::Video => self.normal.push_back(packet),
            ReplyClass::Media if self.traffic.media => {
                self.push_rank(packet, ReplyClass::Playback);
            }
            ReplyClass::Media => self.normal.push_back(packet),
            ReplyClass::Playback => self.push_rank(packet, ReplyClass::Playback),
            ReplyClass::Upload => self.push_rank(packet, ReplyClass::Upload),
            ReplyClass::Normal => self.normal.push_back(packet),
        }
    }

    fn next_rank(&mut self) -> usize {
        let (first, second) = match self.policy.strength {
            PriorityStrength::Equal => {
                for _ in 0..3 {
                    let rank = self.cursor;
                    self.cursor = (rank + 1) % 3;
                    if !self.queues[rank].is_empty() {
                        return rank;
                    }
                }
                return 0;
            }
            PriorityStrength::Moderate => (2, 1),
            PriorityStrength::Strong => (4, 2),
        };
        let [high, middle, low] = &self.queues;
        if !high.is_empty() && (self.first_run < first || (middle.is_empty() && low.is_empty())) {
            self.first_run = self.first_run.saturating_add(1);
            return 0;
        }
        self.first_run = 0;
        if !middle.is_empty() && (self.second_run < second || low.is_empty()) {
            self.second_run = self.second_run.saturating_add(1);
            return 1;
        }
        self.second_run = 0;
        2
    }
}

#[test]
fn downloads_above_apps_take_first_turns_and_apps_still_progress() {
    let traffic = TrafficPriority {
        downloads: true,
        downloads_over_apps: true,
        ..TrafficPriority::default()
    };
    let mut batch = ReplyBatch::new(TunPriority::default(), traffic);
    for i in 0..8 {
        batch.push(ReplyClass::Download, vec![i]);
    }
    batch.push(ReplyClass::Gaming, vec![10]);
    batch.push(ReplyClass::Interactive, vec![11]);
    let sent: Vec<u8> = batch.flatten().collect();
    assert_eq!(sent, [0, 1, 2, 3, 10, 11, 4, 5, 6, 7]);
}

#[test]
fn traffic_type_switches_demote_detected_classes() {
    let off = TrafficPriority {
        downloads: false,
        downloads_over_apps: false,
        video: false,
        media: false,
    };
    let mut batch = ReplyBatch::new(TunPriority::default(), off);
    batch.push(ReplyClass::Download, vec![1]);
    batch.push(ReplyClass::Video, vec![2]);
    batch.push(ReplyClass::Media, vec![3]);
    batch.push(ReplyClass::Normal, vec![4]);
    assert_eq!(batch.flatten().collect::<Vec<_>>(), [1, 2, 3, 4]);
    let mut batch = ReplyBatch::new(TunPriority::default(), TrafficPriority::default());
    batch.push(ReplyClass::Download, vec![1]);
    batch.push(ReplyClass::Video, vec![2]);
    batch.push(ReplyClass::Media, vec![3]);
    batch.push(ReplyClass::Normal, vec![4]);
    let sent: Vec<u8> = batch.flatten().collect();
    assert_eq!(&sent[..2], [2, 3]);
    assert!(sent.contains(&1) && sent.contains(&4));
    assert!(sent.iter().position(|id| *id == 1) < sent.iter().position(|id| *id == 4));
}

#[test]
fn gaming_burst_yields_to_other_traffic() {
    let mut batch = ReplyBatch::default();
    for i in 0..8 {
        batch.push(ReplyClass::Gaming, vec![i]);
    }
    batch.push(ReplyClass::Normal, vec![10]);
    assert_eq!(
        batch.flatten().collect::<Vec<_>>(),
        [0, 1, 2, 10, 3, 4, 5, 6, 7]
    );
}
#[test]
fn gaming_chat_and_download_each_make_progress_in_order() {
    let mut batch = ReplyBatch::default();
    for i in 0..7 {
        batch.push(ReplyClass::Gaming, vec![i]);
    }
    for i in 10..14 {
        batch.push(ReplyClass::Interactive, vec![i]);
    }
    for i in 20..23 {
        batch.push(ReplyClass::Download, vec![i]);
    }
    assert_eq!(
        batch.flatten().collect::<Vec<_>>(),
        [0, 1, 2, 10, 20, 3, 4, 5, 11, 21, 6, 12, 22, 13]
    );
}

impl Iterator for ReplyBatch {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        // Downloads selected above apps get up to four first turns in each
        // round while prioritized apps keep their bounded turns.
        if self.traffic.downloads_over_apps && self.traffic.downloads && self.download_run < 4 {
            if let Some(packet) = self.downloads_first.pop_front() {
                self.download_run += 1;
                return Some(packet);
            }
        }
        // Each round reserves up to three game replies, one chat reply and
        // one turn of the existing scheduler. Skip empty lanes immediately.
        if !self.games.is_empty() && self.game_run < 3 {
            self.game_run += 1;
            return self.games.pop_front();
        }
        if !self.chat_served && !self.chat.is_empty() {
            self.chat_served = true;
            return self.chat.pop_front();
        }
        self.game_run = 0;
        self.chat_served = false;
        self.download_run = 0;
        let queues_empty = self.queues.iter().all(VecDeque::is_empty);
        if self.normal.is_empty() && queues_empty {
            if let Some(packet) = self.downloads_first.pop_front() {
                self.download_run = 1;
                return Some(packet);
            }
            if !self.games.is_empty() {
                self.game_run = 1;
                return self.games.pop_front();
            }
            self.chat_served = true;
            return self.chat.pop_front();
        }
        if !self.normal.is_empty()
            && (self.priority_run >= self.policy.normal_interval || queues_empty)
        {
            self.priority_run = 0;
            return self.normal.pop_front();
        }
        self.priority_run = self.priority_run.saturating_add(1);
        let rank = self.next_rank();
        self.queues[rank].pop_front()
    }
}

// Measure bytes across reads so packet boundaries do not decide whether a busy
// stream can borrow queue space. This never delays a read to collect a sample.
#[derive(Default)]
struct DownloadBurst {
    sample_start: Option<tokio::time::Instant>,
    variation: ArrivalVariation,
    bytes: usize,
    hinted: bool,
    until: Option<tokio::time::Instant>,
}

impl DownloadBurst {
    fn record(&mut self, now: tokio::time::Instant, bytes: usize, read_wait: Option<Duration>) {
        if let Some(wait) = read_wait {
            self.variation.observe(wait);
        }
        let tolerance = self.variation.tolerance_ms();
        if self
            .sample_start
            .is_none_or(|start| now.duration_since(start) > Duration::from_millis(40 + tolerance))
        {
            self.sample_start = Some(now);
            self.bytes = 0;
        }
        self.bytes += bytes;
        let threshold = if self.hinted { 2048 } else { 4096 };
        if self.bytes >= threshold {
            self.until = Some(now + Duration::from_millis(150 + 4 * tolerance));
            self.sample_start = None;
        }
    }

    fn deadline(&self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
        self.until.filter(|end| *end > now)
    }

    fn extra_slots(&self, base: usize) -> usize {
        base + base * self.variation.tolerance_ms() as usize
            / ArrivalVariation::MAX_TOLERANCE_MS as usize
    }
}

struct DownloadQueue {
    upload_first: bool,
    base: usize,
    bulk: bool,
    adaptive: bool,
    sender: mpsc::Sender<DownloadMsg>,
    pool: Arc<Semaphore>,
}

/// Recognized downloads get a larger per-flow ring so one transfer can use
/// available bandwidth. The count is bounded by `MAX_BULK_FLOWS`.
fn bulk_tcp_buffer(base: usize) -> usize {
    base.saturating_mul(4)
        .clamp(128 * 1024, BULK_TCP_BUFFER_MAX)
}

impl DownloadQueue {
    // A single producer reserves only enough slots to enforce the current depth.
    // Extra payload always needs a shared credit, even when the channel has room.
    async fn reserve(
        &self,
        extra: usize,
    ) -> Option<(mpsc::Permit<'_, DownloadMsg>, Option<OwnedSemaphorePermit>)> {
        let capacity = self.sender.max_capacity();
        if self.sender.capacity() > capacity - self.base {
            return Some((self.sender.reserve().await.ok()?, None));
        }
        if extra > 0 && capacity > self.base {
            let limit = (self.base + extra).min(capacity);
            let mut slots = self.sender.reserve_many(capacity - limit + 1).await.ok()?;
            let slot = slots.next()?;
            drop(slots);
            if self.sender.capacity() >= capacity - self.base {
                return Some((slot, None));
            }
            if let Ok(credit) = self.pool.clone().try_acquire_owned() {
                return Some((slot, Some(credit)));
            }
        }
        let mut slots = self
            .sender
            .reserve_many(capacity - self.base + 1)
            .await
            .ok()?;
        Some((slots.next()?, None))
    }
}

async fn run_outbound(
    dial: BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>>,
    mut upload_rx: mpsc::Receiver<UploadMsg>,
    downloads: DownloadQueue,
    reply_ready: Option<Arc<Notify>>,
    observer: Option<Arc<dyn FlowObserver>>,
    flow_id: u64,
    key: FlowKey,
) {
    let wake_loop = || {
        if let Some(reply_ready) = &reply_ready {
            reply_ready.notify_one();
        }
    };
    let outbound = match dial.await {
        Ok(stream) => {
            if let Some(observer) = &observer {
                observer.dialed(flow_id, &key);
            }
            stream
        }
        Err(error) => {
            if let Some(observer) = &observer {
                observer.dial_failed(flow_id, &key, &error.to_string());
            }
            if downloads
                .sender
                .send(DownloadMsg::Failed(error.to_string()))
                .await
                .is_ok()
            {
                wake_loop();
            }
            return;
        }
    };
    let (mut reader, mut writer) = tokio::io::split(outbound);
    let upload = pump_upload(&mut writer, &mut upload_rx, reply_ready.as_deref());
    let download = async {
        let chunk = if downloads.bulk {
            2 * PUMP_CHUNK
        } else {
            PUMP_CHUNK
        };
        let mut buffer = crate::splice::AdaptiveReadBuffer::new(chunk);
        let mut burst = DownloadBurst::default();
        let mut hint = crate::traffic::ResponseHint::default();
        let mut received = 0u64;
        let mut consecutive_reads = 0;
        let mut limit = 0;
        loop {
            let deadline = if downloads.bulk {
                None
            } else {
                burst.deadline(tokio::time::Instant::now())
            };
            let extra = if downloads.bulk {
                downloads.base.saturating_mul(3)
            } else if deadline.is_some() {
                burst.extra_slots(downloads.base)
            } else {
                0
            };
            let Some((permit, credit)) = downloads.reserve(extra).await else {
                return;
            };
            // Measure only the read wait. Queue pressure is local, not network jitter.
            let started = downloads.adaptive.then(tokio::time::Instant::now);
            let read = if let (Some(until), Some(_)) = (deadline, &credit) {
                if tokio::time::Instant::now() >= until {
                    continue;
                }
                match tokio::time::timeout_at(until, buffer.read(&mut reader)).await {
                    Ok(result) => result,
                    Err(_) => continue,
                }
            } else {
                buffer.read(&mut reader).await
            };
            let message = match read {
                Ok([]) => DownloadMsg::Finished,
                Ok(data) => {
                    let now = tokio::time::Instant::now();
                    let response = hint.feed(data);
                    limit = limit.max(response);
                    received = received.saturating_add(data.len() as u64);
                    burst.hinted = downloads.adaptive && received <= limit;
                    burst.record(
                        now,
                        data.len(),
                        started.map(|start| now.duration_since(start)),
                    );
                    DownloadMsg::Data(data.to_vec(), credit, hint.window(response))
                }
                Err(error) => DownloadMsg::Failed(error.to_string()),
            };
            let finished = !matches!(message, DownloadMsg::Data(..));
            permit.send(message);
            wake_loop();
            if finished {
                return;
            }
            if !downloads.upload_first {
                consecutive_reads += 1;
                if consecutive_reads == 8 {
                    consecutive_reads = 0;
                    tokio::task::yield_now().await;
                }
            }
        }
    };
    let receive = async {
        download.await;
        Ok(())
    };
    let result = if downloads.upload_first {
        tokio::try_join!(biased; upload, receive)
    } else {
        tokio::try_join!(biased; receive, upload)
    };
    if let Err(error) = result {
        if downloads
            .sender
            .send(DownloadMsg::Failed(error.to_string()))
            .await
            .is_ok()
        {
            wake_loop();
        }
    }
}

// Combine only chunks already queued. A short request never waits for a larger batch.
async fn pump_upload<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    uploads: &mut mpsc::Receiver<UploadMsg>,
    wake: Option<&Notify>,
) -> io::Result<()> {
    let mut written = 0;
    while let Some(UploadMsg::Data(mut pending)) = uploads.recv().await {
        let mut consumed = 1;
        let mut finished = false;
        while pending.len() < CHANNEL_CHUNK && consumed < 16 {
            match uploads.try_recv() {
                Ok(UploadMsg::Data(chunk)) => {
                    consumed += 1;
                    if pending.len() + chunk.len() > CHANNEL_CHUNK {
                        writer.write_all(&pending).await?;
                        written += pending.len();
                        pending = chunk;
                        break;
                    }
                    pending.extend_from_slice(&chunk);
                }
                Ok(UploadMsg::Finish) => {
                    finished = true;
                    break;
                }
                Err(_) => break,
            }
        }
        // A newly available slot can unblock unread socket data or a pending FIN.
        if uploads.capacity() <= consumed {
            if let Some(wake) = wake {
                wake.notify_one();
            }
        }
        writer.write_all(&pending).await?;
        if finished {
            break;
        }
        written += pending.len();
        if uploads.is_empty() {
            writer.flush().await?;
            written = 0;
        } else if written >= 4 * CHANNEL_CHUNK {
            // Let the download half run even with a continuously ready writer.
            written = 0;
            tokio::task::yield_now().await;
        }
    }
    writer.flush().await?;
    writer.shutdown().await
}

fn parse_tcp_header(packet: &[u8]) -> Option<TcpHeader> {
    let version = packet.first()? >> 4;
    let (tcp_offset, protocol_ok, source, destination) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len != 0 && total_len > packet.len() {
                return None;
            }
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            (
                header_len,
                packet[9] == 6,
                IpAddr::V4(source),
                IpAddr::V4(destination),
            )
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            // IPv6 extension headers are not walked yet; direct TCP only.
            let mut source_bytes = [0_u8; 16];
            source_bytes.copy_from_slice(&packet[8..24]);
            let mut destination_bytes = [0_u8; 16];
            destination_bytes.copy_from_slice(&packet[24..40]);
            (
                40,
                packet[6] == 6,
                IpAddr::V6(std::net::Ipv6Addr::from(source_bytes)),
                IpAddr::V6(std::net::Ipv6Addr::from(destination_bytes)),
            )
        }
        _ => return None,
    };
    if !protocol_ok || packet.len() < tcp_offset + 20 {
        return None;
    }
    let tcp = &packet[tcp_offset..];
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    Some(TcpHeader {
        client: SocketAddr::new(source, source_port),
        target: SocketAddr::new(destination, destination_port),
        syn: flags & 0x02 != 0,
        ack: flags & 0x10 != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};

    struct EchoDialer {
        targets: Arc<Mutex<Vec<Target>>>,
    }

    impl FlowDialer for EchoDialer {
        fn dial_observed(
            &self,
            target: Target,
            flow_id: u64,
            key: &FlowKey,
            observer: &Arc<dyn FlowObserver>,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            observer.decided(
                flow_id,
                key,
                &FlowRouteInfo {
                    balancer: None,
                    outcome: FlowOutcome::Direct,
                    outbound: "direct".to_string(),
                    rule: Some(2),
                    stage: "domain".to_string(),
                    domain: Some("203.0.113.13".to_string()),
                },
            );
            self.dial(target)
        }

        fn dial(
            &self,
            target: Target,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            self.targets.lock().expect("lock").push(target);
            Box::pin(async move {
                let (server_side, mut app_side) = duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    app_side
                        .read_to_end(&mut request)
                        .await
                        .expect("echo reads request");
                    app_side
                        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                        .await
                        .expect("echo writes response");
                    app_side
                        .write_all(&request)
                        .await
                        .expect("echo writes body");
                    app_side.shutdown().await.expect("echo shuts down");
                });
                Ok(Box::new(server_side) as Box<dyn OutboundIo>)
            })
        }
    }

    struct FailingDialer;

    impl FlowDialer for FailingDialer {
        fn dial(
            &self,
            _target: Target,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            Box::pin(async {
                Err(OutboundError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "mock dial failed",
                )))
            })
        }
    }

    struct TrackedStream {
        inner: tokio::io::DuplexStream,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for TrackedStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for TrackedStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TrackedStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    type ClosedRecord = (u64, FlowKey, u64, u64, String);

    #[derive(Default)]
    struct RecordingObserver {
        opened: Mutex<Vec<(u64, FlowKey)>>,
        dialed: Mutex<Vec<(u64, FlowKey)>>,
        dial_failed: Mutex<Vec<(u64, FlowKey, String)>>,
        decided: Mutex<Vec<(u64, FlowKey, FlowRouteInfo)>>,
        metered: Mutex<Vec<(u64, FlowKey, u64, u64)>>,
        closed: Mutex<Vec<ClosedRecord>>,
    }

    impl FlowObserver for RecordingObserver {
        fn opened(&self, flow_id: u64, key: &FlowKey) {
            self.opened
                .lock()
                .expect("opened lock")
                .push((flow_id, key.clone()));
        }

        fn dialed(&self, flow_id: u64, key: &FlowKey) {
            self.dialed
                .lock()
                .expect("dialed lock")
                .push((flow_id, key.clone()));
        }

        fn dial_failed(&self, flow_id: u64, key: &FlowKey, error: &str) {
            self.dial_failed.lock().expect("dial_failed lock").push((
                flow_id,
                key.clone(),
                error.to_string(),
            ));
        }

        fn decided(&self, flow_id: u64, key: &FlowKey, route: &FlowRouteInfo) {
            self.decided
                .lock()
                .expect("decided lock")
                .push((flow_id, key.clone(), route.clone()));
        }

        fn metered(&self, flow_id: u64, key: &FlowKey, bytes_up: u64, bytes_down: u64) {
            self.metered.lock().expect("metered lock").push((
                flow_id,
                key.clone(),
                bytes_up,
                bytes_down,
            ));
        }

        fn closed(
            &self,
            flow_id: u64,
            key: &FlowKey,
            bytes_up: u64,
            bytes_down: u64,
            reason: &str,
        ) {
            self.closed.lock().expect("closed lock").push((
                flow_id,
                key.clone(),
                bytes_up,
                bytes_down,
                reason.to_string(),
            ));
        }
    }

    struct TrackedDialer {
        dropped: Arc<AtomicBool>,
    }

    impl FlowDialer for TrackedDialer {
        fn dial(
            &self,
            _target: Target,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            let dropped = Arc::clone(&self.dropped);
            Box::pin(async move {
                let (server_side, _app_side) = duplex(1024);
                Ok(Box::new(TrackedStream {
                    inner: server_side,
                    dropped,
                }) as Box<dyn OutboundIo>)
            })
        }
    }

    struct TestClient {
        iface: Interface,
        device: IpDevice,
        sockets: SocketSet<'static>,
        handle: SocketHandle,
    }

    impl TestClient {
        fn new(target: Ipv4Addr, port: u16) -> Self {
            let mut device = IpDevice {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                mtu: 1500,
            };
            let mut config = IfaceConfig::new(HardwareAddress::Ip);
            config.random_seed = 7;
            let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|addresses| {
                addresses
                    .push(IpCidr::new(
                        IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
                        24,
                    ))
                    .expect("client address");
            });
            iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1))
                .expect("default route");
            let mut sockets = SocketSet::new(Vec::new());
            let octets = target.octets();
            let socket = TcpSocket::new(
                tcp::SocketBuffer::new(vec![0_u8; 64 * 1024]),
                tcp::SocketBuffer::new(vec![0_u8; 64 * 1024]),
            );
            let handle = sockets.add(socket);
            sockets
                .get_mut::<TcpSocket>(handle)
                .connect(
                    iface.context(),
                    (
                        IpAddress::Ipv4(Ipv4Address::new(
                            octets[0], octets[1], octets[2], octets[3],
                        )),
                        port,
                    ),
                    40_000_u16,
                )
                .expect("connect");
            Self {
                iface,
                device,
                sockets,
                handle,
            }
        }

        fn new_v6(target: Ipv6Addr, port: u16) -> Self {
            let mut device = IpDevice {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                mtu: 1500,
            };
            let mut config = IfaceConfig::new(HardwareAddress::Ip);
            config.random_seed = 7;
            let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|addresses| {
                addresses
                    .push(IpCidr::new(
                        IpAddress::Ipv6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
                        64,
                    ))
                    .expect("client IPv6 address");
            });
            iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
                .expect("IPv6 default route");
            let mut sockets = SocketSet::new(Vec::new());
            let socket = TcpSocket::new(
                tcp::SocketBuffer::new(vec![0_u8; 64 * 1024]),
                tcp::SocketBuffer::new(vec![0_u8; 64 * 1024]),
            );
            let handle = sockets.add(socket);
            sockets
                .get_mut::<TcpSocket>(handle)
                .connect(iface.context(), (IpAddress::Ipv6(target), port), 40_000_u16)
                .expect("IPv6 connect");
            Self {
                iface,
                device,
                sockets,
                handle,
            }
        }

        fn socket(&self) -> &TcpSocket<'static> {
            self.sockets.get::<TcpSocket>(self.handle)
        }

        fn socket_mut(&mut self) -> &mut TcpSocket<'static> {
            self.sockets.get_mut::<TcpSocket>(self.handle)
        }

        fn poll(&mut self, now_ms: i64) {
            self.iface.poll(
                SmolInstant::from_millis(now_ms),
                &mut self.device,
                &mut self.sockets,
            );
        }
    }

    fn exchange_packets(client: &mut TestClient, engine: &mut TcpTerminator, now_ms: i64) {
        client.poll(now_ms);
        let from_client: Vec<Vec<u8>> = client.device.tx.drain(..).collect();
        for packet in from_client {
            engine.ingress_packet(&packet).expect("ingress");
        }
        client.device.rx.extend(engine.poll_at(now_ms));
        client.poll(now_ms);
    }

    async fn pump(client: &mut TestClient, engine: &mut TcpTerminator, now_ms: i64) {
        exchange_packets(client, engine, now_ms);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        client.poll(now_ms);
    }

    async fn wait_established(client: &mut TestClient, engine: &mut TcpTerminator) {
        let mut now = 0_i64;
        for _ in 0..200 {
            pump(client, engine, now).await;
            now += 10;
            if client.socket().state() == tcp::State::Established {
                return;
            }
        }
        panic!("TCP handshake through terminator did not establish");
    }

    #[tokio::test]
    async fn competing_http_flows_keep_payload_order_and_only_media_extends_priority() {
        struct Peers(mpsc::UnboundedSender<(u16, tokio::io::DuplexStream)>);
        impl FlowDialer for Peers {
            fn dial(
                &self,
                target: Target,
            ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
                let (stream, peer) = duplex(128 * 1024);
                self.0.send((target.port, peer)).unwrap();
                Box::pin(async move { Ok(Box::new(stream) as Box<dyn OutboundIo>) })
            }
        }
        let (sender, mut peers) = mpsc::unbounded_channel();
        let mut engine = TcpTerminator::new(
            Arc::new(crate::handoff::FlowHandoff::new(Arc::new(Peers(sender)))),
            NetstackConfig::default(),
        )
        .unwrap();
        let mut clients = [
            TestClient::new(Ipv4Addr::new(203, 0, 113, 1), 80),
            TestClient::new(Ipv4Addr::new(203, 0, 113, 2), 81),
        ];
        let mut servers = Vec::new();
        for client in &mut clients {
            wait_established(client, &mut engine).await;
            pump(client, &mut engine, 40).await;
            servers.push(peers.try_recv().unwrap());
        }
        let mut expected = Vec::new();
        for (port, server) in &mut servers {
            let mime = if *port == 80 {
                "text/plain"
            } else {
                "video/mp4"
            };
            let mut response =
                format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: 98304\r\n\r\n")
                    .into_bytes();
            response.extend((0..98304).map(|i| (i % 251) as u8));
            server.write_all(&response[..22]).await.unwrap();
            tokio::task::yield_now().await;
            server.write_all(&response[22..]).await.unwrap();
            expected.push(response);
        }
        let mut received = [Vec::new(), Vec::new()];
        let mut competed = false;
        for tick in 0..200 {
            tokio::task::yield_now().await;
            let now = 50 + tick * 10;
            for client in &mut clients {
                client.poll(now);
                for packet in client.device.tx.drain(..) {
                    engine.ingress_packet(&packet).unwrap();
                }
            }
            let mut batch = ReplyBatch::default();
            let packets = engine.poll_at(now);
            batch.add_tcp(&engine, packets);
            if !batch.queues[0].is_empty() && !batch.queues[2].is_empty() {
                competed = true;
                for (queue, port) in [(&batch.queues[0], 81), (&batch.queues[2], 80)] {
                    assert!(
                        queue
                            .iter()
                            .all(|packet| parse_tcp_header(packet).unwrap().client.port() == port)
                    );
                }
            }
            for packet in batch {
                let index = usize::from(parse_tcp_header(&packet).unwrap().client.port() - 80);
                clients[index].device.rx.push_back(packet);
            }
            for (client, bytes) in clients.iter_mut().zip(&mut received) {
                client.poll(now);
                while client.socket().can_recv() {
                    let mut buf = [0; 8192];
                    let n = client.socket_mut().recv_slice(&mut buf).unwrap();
                    bytes.extend_from_slice(&buf[..n]);
                }
            }
            if received
                .iter()
                .zip(&expected)
                .all(|(a, b)| a.len() == b.len())
            {
                break;
            }
        }
        assert!(competed);
        assert!(received.iter().zip(expected).all(|(a, b)| *a == b));
    }

    #[tokio::test]
    async fn seek_on_an_open_tcp_flow_overtakes_a_competing_download() {
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::default(),
            }),
            NetstackConfig::default(),
        )
        .unwrap();
        let mut bulk = TestClient::new(Ipv4Addr::new(203, 0, 113, 1), 80);
        let mut media = TestClient::new(Ipv4Addr::new(203, 0, 113, 2), 443);
        for client in [&mut bulk, &mut media] {
            wait_established(client, &mut engine).await;
            pump(client, &mut engine, 40).await;
        }
        assert_eq!(engine.active_flows(), 2);
        for flow in engine.flows.values_mut() {
            flow.pace.record(std::time::Instant::now(), 3 * 1024 * 1024);
        }
        media.socket_mut().send_slice(&[1; 200]).unwrap();
        exchange_packets(&mut media, &mut engine, 50);
        for flow in engine.flows.values_mut() {
            let (sender, receiver) = mpsc::channel(2);
            flow.download_rx = Some(receiver);
            let byte = if flow.target.port == 443 { 7 } else { 8 };
            sender
                .try_send(DownloadMsg::Data(
                    vec![byte; 8192],
                    None,
                    Default::default(),
                ))
                .unwrap();
        }
        let mut packets = engine.poll_at(60);
        packets.sort_by_key(|p| parse_tcp_header(p).unwrap().client.port());
        assert_eq!(parse_tcp_header(&packets[0]).unwrap().client.port(), 80);
        let mut batch = ReplyBatch::default();
        batch.add_tcp(&engine, packets);
        let packets: Vec<_> = batch.collect();
        assert_eq!(parse_tcp_header(&packets[0]).unwrap().client.port(), 443);
        for packet in packets {
            let client = if parse_tcp_header(&packet).unwrap().client.port() == 443 {
                &mut media
            } else {
                &mut bulk
            };
            client.device.rx.push_back(packet);
        }
        for (client, byte) in [(&mut media, 7), (&mut bulk, 8)] {
            client.poll(60);
            let mut payload = [0; 8192];
            let count = client.socket_mut().recv_slice(&mut payload).unwrap();
            assert!(count > 0);
            assert!(payload[..count].iter().all(|value| *value == byte));
        }
    }

    #[tokio::test]
    async fn tcp_upload_acknowledgments_lead_a_busy_download() {
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::default(),
            }),
            NetstackConfig::default(),
        )
        .unwrap();
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 1), 443);
        wait_established(&mut client, &mut engine).await;
        pump(&mut client, &mut engine, 40).await;
        let sent = client.socket_mut().send_slice(&[7; 48 * 1024]).unwrap();
        assert_eq!(sent, 48 * 1024);
        for tick in 5..100 {
            let now = tick * 10;
            client.poll(now);
            for packet in client.device.tx.drain(..) {
                engine.ingress_packet(&packet).unwrap();
            }
            let replies = engine.poll_at(now);
            if engine.flows.values().next().unwrap().bytes_up >= 16 * 1024 && !replies.is_empty() {
                let mut batch = ReplyBatch::default();
                batch.push(ReplyClass::Download, vec![1]);
                batch.add_tcp(&engine, replies);
                assert!(!batch.queues[1].is_empty());
                assert_eq!(
                    parse_tcp_header(&batch.next().unwrap())
                        .unwrap()
                        .client
                        .port(),
                    443
                );
                assert_eq!(batch.last().unwrap(), vec![1]);
                return;
            }
            client.device.rx.extend(replies);
            tokio::task::yield_now().await;
        }
        panic!("no upload acknowledgment reached the scheduler");
    }

    #[test]
    fn selected_priority_orders_apply_weights_and_bound_ordinary_waits() {
        use PriorityOrder::*;
        use ReplyClass::{Download, Normal, Playback, Upload};
        for (order, ranks) in [
            (PlaybackUploadDownload, [Playback, Upload, Download]),
            (PlaybackDownloadUpload, [Playback, Download, Upload]),
            (UploadPlaybackDownload, [Upload, Playback, Download]),
            (UploadDownloadPlayback, [Upload, Download, Playback]),
            (DownloadPlaybackUpload, [Download, Playback, Upload]),
            (DownloadUploadPlayback, [Download, Upload, Playback]),
        ] {
            assert_eq!(
                order.upload_first(),
                ranks.iter().find(|c| **c != Playback) == Some(&Upload)
            );
            for (strength, expected) in [
                (PriorityStrength::Equal, [0, 1, 2, 0, 1, 2]),
                (PriorityStrength::Moderate, [0, 0, 1, 0, 0, 2]),
                (PriorityStrength::Strong, [0, 0, 0, 0, 1, 0]),
            ] {
                for interval in [1, 2, 4] {
                    let mut batch = ReplyBatch::new(
                        TunPriority {
                            order,
                            strength,
                            normal_interval: interval,
                        },
                        TrafficPriority::default(),
                    );
                    for seq in 0..32 {
                        for (id, class) in ranks.into_iter().chain([Normal]).enumerate() {
                            batch.push(class, vec![id as u8, seq]);
                        }
                    }
                    let mut seen = [0; 4];
                    let mut priority = Vec::new();
                    let mut gap = 0;
                    for packet in batch {
                        let id = packet[0] as usize;
                        assert_eq!(packet[1], seen[id]);
                        seen[id] += 1;
                        if id == 3 {
                            gap = 0;
                        } else {
                            priority.push(packet[0]);
                            gap += 1;
                            assert!(seen[3] == 32 || gap <= interval);
                        }
                    }
                    assert_eq!(&priority[..6], &expected);
                    assert_eq!(seen, [32; 4]);
                }
            }
        }
    }

    #[test]
    fn reject_invalid_ordinary_service_interval() {
        let config = NetstackConfig {
            priority: TunPriority {
                normal_interval: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(matches!(
            TcpTerminator::new(Arc::new(FailingDialer), config),
            Err(NetstackError::InvalidConfig(_))
        ));
    }

    #[test]
    fn active_uploads_lead_downloads_and_all_waiting_classes_progress() {
        use ReplyClass::{Download, Normal, Playback, Upload};
        let mut batch = ReplyBatch::default();
        for i in 0..12 {
            batch.push(Download, vec![100 + i]);
            batch.push(Upload, vec![i]);
        }
        let first = batch.by_ref().take(6).flatten().collect::<Vec<_>>();
        assert_eq!(first, [0, 1, 100, 2, 3, 101]);
        let mut mixed = ReplyBatch::default();
        for i in 0..64 {
            for (id, class) in [Normal, Download, Upload, Playback].into_iter().enumerate() {
                mixed.push(class, vec![id as u8, i]);
            }
        }
        let mut counts = [0; 4];
        for (index, packet) in mixed.enumerate() {
            let id = packet[0] as usize;
            assert_eq!(packet[1], counts[id]);
            counts[id] += 1;
            if index < 4 {
                assert_eq!(id, 3);
            }
            if index == 4 {
                assert_eq!(id, 0);
            }
            if index == 19 {
                assert!(counts.iter().all(|count| *count > 0));
            }
        }
        assert_eq!(counts, [64; 4]);
    }

    #[tokio::test]
    async fn backlogged_upload_polls_download_before_draining() {
        let (sender, mut uploads) = mpsc::channel(16);
        for _ in 0..16 {
            sender
                .try_send(UploadMsg::Data(vec![1; CHANNEL_CHUNK]))
                .unwrap();
        }
        drop(sender);
        let mut sink = tokio::io::sink();
        let upload = pump_upload(&mut sink, &mut uploads, None);
        tokio::pin!(upload);
        tokio::select! {
            biased;
            _ = &mut upload => panic!("upload did not yield"),
            _ = std::future::ready(()) => {}
        }
        upload.await.unwrap();
    }

    #[test]
    fn resumed_segments_move_ahead_of_bulk_without_reordering_or_starving_it() {
        let start = std::time::Instant::now();
        let mut segment = DownloadPace::default();
        let mut continuous = DownloadPace::default();
        for pace in [&mut segment, &mut continuous] {
            pace.record(start, 32 * 1024);
            assert!(pace.prefers_low_latency());
            pace.record(start, 128 * 1024);
            assert!(!pace.prefers_low_latency());
        }
        segment.record(start + Duration::from_secs(1), 128 * 1024);
        assert!(segment.prefers_low_latency());
        let mut batch = ReplyBatch::default();
        for i in 0..64 {
            batch.push(continuous.reply_class(start), vec![i]);
        }
        for i in 64..72 {
            batch.push(segment.reply_class(start + Duration::from_secs(1)), vec![i]);
        }
        let sent: Vec<_> = batch.map(|packet| packet[0]).collect();
        assert_eq!(&sent[..10], &[64, 65, 66, 67, 0, 68, 69, 70, 71, 1]);
        assert!(sent[10..].iter().copied().eq(2..64));
        segment.record(start + Duration::from_secs(1), 2 * 1024 * 1024);
        assert!(!segment.prefers_low_latency());
        segment.record(start + Duration::from_secs(30), 128 * 1024);
        assert!(!segment.prefers_low_latency());
    }

    #[tokio::test]
    async fn full_upload_resumes_and_flushes_short_requests_before_fin() {
        let (sender, mut uploads) = mpsc::channel(2);
        sender.try_send(UploadMsg::Data(b"first".to_vec())).unwrap();
        sender
            .try_send(UploadMsg::Data(b"second".to_vec()))
            .unwrap();
        let (stream, mut peer) = duplex(32);
        let wake = Arc::new(Notify::new());
        let notification = wake.clone();
        let worker = tokio::spawn(async move {
            let mut writer = tokio::io::BufWriter::new(stream);
            pump_upload(&mut writer, &mut uploads, Some(&notification)).await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            wake.notified().await;
            let mut request = [0; 11];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"firstsecond");
            sender
                .send(UploadMsg::Data(vec![9; CHANNEL_CHUNK]))
                .await
                .unwrap();
            sender.send(UploadMsg::Finish).await.unwrap();
            let mut tail = Vec::new();
            peer.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, vec![9; CHANNEL_CHUNK]);
            worker.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn downloads_borrow_only_available_burst_slots_and_return_them_on_cancel() {
        let pool = Arc::new(Semaphore::new(1));
        let (sender, mut receiver) = mpsc::channel(4);
        let queue = DownloadQueue {
            base: 2,
            bulk: false,
            adaptive: false,
            upload_first: true,
            sender,
            pool: pool.clone(),
        };
        for _ in 0..2 {
            let (slot, credit) = queue.reserve(0).await.unwrap();
            assert!(credit.is_none());
            slot.send(DownloadMsg::Data(vec![1], credit, Default::default()));
        }
        let (slot, credit) = queue.reserve(2).await.unwrap();
        slot.send(DownloadMsg::Data(vec![2], credit, Default::default()));
        assert_eq!(pool.available_permits(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(5), queue.reserve(2))
                .await
                .is_err()
        );
        assert_eq!(receiver.len(), 3);
        receiver.close();
        drop(receiver);
        assert_eq!(pool.available_permits(), 1);
    }

    #[derive(Default)]
    struct GamingObserver;
    impl FlowObserver for GamingObserver {
        fn opened(&self, _: u64, _: &FlowKey) {}
        fn closed(&self, _: u64, _: &FlowKey, _: u64, _: u64, _: &str) {}
        fn admission(&self, key: &FlowKey) -> Option<tokio::sync::oneshot::Receiver<Admission>> {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tx.send(match key.destination.port() {
                83 | 84 => Admission::Application,
                85 | 86 => Admission::Game,
                _ => Admission::Ordinary,
            })
            .unwrap();
            Some(rx)
        }
    }

    #[test]
    fn gaming_lookup_queue_caps_bursts_expires_and_releases_capacity() {
        let mut queue = AdmissionQueue::default();
        let observer = GamingObserver;
        for port in 1..=33 {
            let key = FlowKey::new(
                Transport::Udp,
                "10.0.0.2:30000".parse().unwrap(),
                SocketAddr::from(([203, 0, 113, 1], port)),
            );
            for n in 0..6 {
                assert_eq!(queue.defer(Some(&observer), &key, &[n]), port <= 32);
            }
        }
        assert_eq!(queue.0.len(), 32);
        for pending in queue.0.values_mut() {
            assert_eq!(pending.packets, [vec![0], vec![1], vec![2], vec![3]]);
            pending.started -= Duration::from_secs(1);
        }
        assert!(queue.ready().is_empty());
        assert!(queue.0.is_empty());
        assert_eq!(reserve_size(1024), 32);
        assert_eq!(Admission::Application.extra(1024), 16);
        assert_eq!(Admission::Game.extra(usize::MAX), 32);
    }

    #[test]
    fn gaming_tcp_reserve_preserves_streams_and_restores_ack_delay() {
        let config = NetstackConfig {
            max_flows: 1,
            ..Default::default()
        };
        let mut engine = TcpTerminator::new(Arc::new(FailingDialer), config)
            .unwrap()
            .with_observer(Arc::new(GamingObserver));
        for port in 80..=86 {
            let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 10), port);
            client.poll(0);
            let syn = client.device.tx.pop_front().unwrap();
            engine.ingress_packet(&syn).unwrap();
            let replies = engine.poll_at(0);
            assert_eq!(
                replies.len(),
                usize::from(matches!(port, 80 | 81 | 83 | 85)),
                "port {port}"
            );
        }
        assert_eq!(engine.active_flows(), 4);
        let game = engine
            .flows
            .values_mut()
            .find(|f| f.target.port == 85)
            .unwrap();
        let handle = game.socket;
        let normal = game.ack_delay;
        assert!(normal.is_some());
        let (tx, rx) = tokio::sync::watch::channel(None);
        game.gaming = Some(rx);
        tx.send(Some(true)).unwrap();
        engine.poll_at(1);
        assert!(
            engine
                .sockets
                .get::<TcpSocket>(handle)
                .ack_delay()
                .is_none()
        );
        tx.send(Some(false)).unwrap();
        engine.poll_at(2);
        assert_eq!(engine.sockets.get::<TcpSocket>(handle).ack_delay(), normal);
        assert_eq!(engine.active_flows(), 4);
    }

    #[test]
    fn burst_syn_uses_compact_rings_and_saturation_allows_retry() {
        let config = NetstackConfig {
            max_flows: 1,
            ..Default::default()
        };
        let mut engine = TcpTerminator::new(Arc::new(FailingDialer), config).unwrap();
        for port in 80..83 {
            let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 10), port);
            client.poll(0);
            let syn = client.device.tx.pop_front().unwrap();
            engine.ingress_packet(&syn).unwrap();
            let packets = engine.poll_at(0);
            if port == 82 {
                assert!(packets.is_empty());
                assert_eq!(engine.active_flows(), 2);
                break;
            }
            assert_eq!(packets.len(), 1);
            let flow = engine
                .flows
                .values()
                .find(|f| f.target.port == port)
                .unwrap();
            let socket = engine.sockets.get::<TcpSocket>(flow.socket);
            assert_eq!(
                socket.recv_capacity(),
                if port == 80 {
                    DEFAULT_TCP_BUFFER
                } else {
                    16384
                }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn irregular_reads_expand_the_window_then_release_extra_capacity() {
        let mut adaptive = DownloadBurst::default();
        let mut fixed = DownloadBurst::default();
        let mut now = tokio::time::Instant::now();
        for gap in [1, 25, 1, 25] {
            let wait = Duration::from_millis(gap);
            now += wait;
            adaptive.record(now, 1024, Some(wait));
            fixed.record(now, 1024, None);
        }
        assert!(fixed.deadline(now).is_none());
        assert!(
            adaptive
                .deadline(now + Duration::from_millis(151))
                .is_some()
        );
        assert!(adaptive.extra_slots(32) > 32);
        for gap in [180, 1, 180, 1] {
            let wait = Duration::from_millis(gap);
            now += wait;
            adaptive.record(now, 4096, Some(wait));
        }
        assert_eq!(adaptive.extra_slots(32), 64);
        assert_eq!(
            adaptive.deadline(now).unwrap() - now,
            Duration::from_millis(470)
        );
        for _ in 0..32 {
            now += Duration::from_millis(5);
            adaptive.record(now, 4096, Some(Duration::from_millis(5)));
        }
        assert_eq!(adaptive.extra_slots(32), 32);
        assert!(
            adaptive
                .deadline(now + Duration::from_millis(150))
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn http_media_borrows_early_and_bulk_still_gets_turns() {
        let (mut peer, stream) = duplex(1024);
        let (upload, uploads) = mpsc::channel(1);
        let (sender, mut received) = mpsc::channel(6);
        let pool = Arc::new(Semaphore::new(1));
        let task = tokio::spawn(run_outbound(
            Box::pin(async move { Ok(Box::new(stream) as Box<dyn OutboundIo>) }),
            uploads,
            DownloadQueue {
                base: 2,
                bulk: false,
                adaptive: true,
                upload_first: true,
                sender,
                pool: pool.clone(),
            },
            None,
            None,
            1,
            FlowKey::new(
                Transport::Tcp,
                "10.0.0.2:40000".parse().unwrap(),
                "203.0.113.1:80".parse().unwrap(),
            ),
        ));
        let mut payload = vec![1; 3072];
        let header = b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n";
        payload[..header.len()].copy_from_slice(header);
        peer.write_all(&payload).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(received.len(), 3);
        assert_eq!(pool.available_permits(), 0);
        let mut bytes = Vec::new();
        let mut media = DownloadPace::default();
        for _ in 0..3 {
            let Some(DownloadMsg::Data(data, _, limit)) = received.recv().await else {
                panic!("missing data")
            };
            if limit.end > 0 || limit.explicit_type {
                media.response(limit);
            }
            bytes.extend(data);
        }
        assert_eq!(bytes, payload);
        let now = std::time::Instant::now();
        media.record(now, 128 * 1024);
        let mut ordinary = DownloadPace::default();
        ordinary.record(now, 128 * 1024);
        let mut batch = ReplyBatch::default();
        for i in 0..10 {
            batch.push(ordinary.reply_class(now), vec![100 + i]);
            batch.push(media.reply_class(now), vec![i]);
        }
        assert_eq!(
            batch.take(10).flatten().collect::<Vec<_>>(),
            [0, 1, 2, 3, 100, 4, 5, 6, 7, 101]
        );
        media.record(now, 2 * 1024 * 1024);
        assert!(!media.prefers_low_latency());
        drop(upload);
        peer.shutdown().await.unwrap();
        task.await.unwrap();
        assert_eq!(pool.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fragmented_burst_uses_spare_slots_without_losing_order() {
        let (mut peer, stream) = duplex(1024);
        let (upload, uploads) = mpsc::channel(1);
        let (downloads, mut received) = mpsc::channel(8);
        let pool = Arc::new(Semaphore::new(4));
        let task = tokio::spawn(run_outbound(
            Box::pin(async move { Ok(Box::new(stream) as Box<dyn OutboundIo>) }),
            uploads,
            DownloadQueue {
                base: downloads.max_capacity() / 2,
                bulk: false,
                adaptive: false,
                upload_first: true,
                sender: downloads,
                pool: pool.clone(),
            },
            None,
            None,
            1,
            FlowKey::new(
                Transport::Tcp,
                "10.0.0.2:40000".parse().unwrap(),
                "203.0.113.1:443".parse().unwrap(),
            ),
        ));
        tokio::time::timeout(Duration::from_millis(100), async {
            for (index, gap) in [1, 8, 3, 10, 4, 12, 6].into_iter().enumerate() {
                peer.write_all(&[index as u8 + 1; 1024]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(gap)).await;
            }
        })
        .await
        .expect("small reads should borrow slots once the base queue fills");
        assert!(received.len() > 4);
        assert_eq!(pool.available_permits(), 0);
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(
            pool.available_permits(),
            1,
            "idle reader returns its unused slot"
        );
        peer.shutdown().await.unwrap();
        for value in 1..=7 {
            let Some(DownloadMsg::Data(data, _, _)) = received.recv().await else {
                panic!("expected data");
            };
            assert_eq!(data, vec![value; 1024]);
        }
        assert!(matches!(received.recv().await, Some(DownloadMsg::Finished)));
        drop(upload);
        task.await.unwrap();
        assert_eq!(pool.available_permits(), 4);
    }

    #[tokio::test]
    async fn full_download_queue_stops_reads_until_the_consumer_resumes() {
        for upload_first in [true, false] {
            check_stalled_download(upload_first).await;
        }
    }

    async fn check_stalled_download(upload_first: bool) {
        let (mut peer, stream) = duplex(2048);
        let (upload, uploads) = mpsc::channel(1);
        let (downloads, mut received) = mpsc::channel(2);
        let task = tokio::spawn(run_outbound(
            Box::pin(async move { Ok(Box::new(stream) as Box<dyn OutboundIo>) }),
            uploads,
            DownloadQueue {
                base: downloads.max_capacity() / 2,
                bulk: false,
                adaptive: false,
                upload_first,
                sender: downloads,
                pool: Arc::new(Semaphore::new(1)),
            },
            None,
            None,
            1,
            FlowKey::new(
                Transport::Tcp,
                "10.0.0.2:40000".parse().unwrap(),
                "203.0.113.1:80".parse().unwrap(),
            ),
        ));
        peer.write_all(&[1; 2048]).await.unwrap();
        peer.write_all(&[2; 2048]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), peer.write_all(&[3]))
                .await
                .is_err()
        );
        upload.send(UploadMsg::Data(vec![9])).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read_u8())
                .await
                .unwrap()
                .unwrap(),
            9
        );
        for value in [1, 2] {
            let Some(DownloadMsg::Data(data, _, _)) = received.recv().await else {
                panic!("expected data");
            };
            assert_eq!(data, vec![value; 2048]);
        }
        peer.shutdown().await.unwrap();
        assert!(matches!(received.recv().await, Some(DownloadMsg::Finished)));
        drop(upload);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn slow_peers_bound_both_directions_and_resume_in_order() {
        struct PendingDialer;
        impl FlowDialer for PendingDialer {
            fn dial(
                &self,
                _: Target,
            ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
                Box::pin(std::future::pending())
            }
        }
        let mut engine =
            TcpTerminator::new(Arc::new(PendingDialer), NetstackConfig::default()).expect("engine");
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 10), 80);
        wait_established(&mut client, &mut engine).await;
        pump(&mut client, &mut engine, 100).await;

        // Control both ends of the bridge without depending on task scheduling.
        let flow = engine.flows.values_mut().next().expect("flow");
        flow.task.take().expect("dial started").abort();
        let (up, mut uploads) = mpsc::channel(CHANNEL_CAPACITY);
        let (downloads, down) = mpsc::channel(CHANNEL_CAPACITY);
        flow.upload_tx = Some(up);
        flow.download_rx = Some(down);
        const BLOCKS: usize = 512;
        let mut sent = 0;
        let mut queued = 0;
        let mut received = 0;
        let mut uploaded = 0;
        let mut buf = [0; 5003];
        let mut bounded = false;
        for tick in 0..4000 {
            if sent < BLOCKS * PUMP_CHUNK && client.socket().can_send() {
                let block = [((sent / PUMP_CHUNK) % 251) as u8; PUMP_CHUNK];
                sent += client
                    .socket_mut()
                    .send_slice(&block[sent % PUMP_CHUNK..])
                    .expect("send");
            }
            if queued < BLOCKS && downloads.capacity() > 0 {
                downloads
                    .try_send(DownloadMsg::Data(
                        vec![(queued % 251) as u8; PUMP_CHUNK],
                        None,
                        Default::default(),
                    ))
                    .expect("queue");
                queued += 1;
            }
            exchange_packets(&mut client, &mut engine, 110 + tick * 10);
            if tick < 512 {
                continue;
            }
            if tick == 512 {
                eprintln!("backlog offered up={sent} down={}", queued * PUMP_CHUNK);
                bounded = sent <= CHANNEL_CAPACITY * CHANNEL_CHUNK + 2 * DEFAULT_TCP_BUFFER
                    && queued * PUMP_CHUNK
                        <= (CHANNEL_CAPACITY + 1) * PUMP_CHUNK + 2 * DEFAULT_TCP_BUFFER;
            }
            while let Ok(UploadMsg::Data(chunk)) = uploads.try_recv() {
                for byte in chunk {
                    assert_eq!(byte, ((uploaded / PUMP_CHUNK) % 251) as u8);
                    uploaded += 1;
                }
            }
            if client.socket().can_recv() {
                let n = client.socket_mut().recv_slice(&mut buf).expect("read");
                for &byte in &buf[..n] {
                    assert_eq!(byte, ((received / PUMP_CHUNK) % 251) as u8);
                    received += 1;
                }
            }
            if uploaded == BLOCKS * PUMP_CHUNK && received == BLOCKS * PUMP_CHUNK {
                eprintln!("backlog drained tick={tick}");
                assert!(bounded, "both producers must pause while readers stall");
                return;
            }
        }
        panic!("transfer stalled at {uploaded} up and {received} down");
    }

    #[tokio::test]
    async fn terminates_tcp_through_dialer_with_half_close_and_accounting() {
        let targets = Arc::new(Mutex::new(Vec::new()));
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::clone(&targets),
            }),
            NetstackConfig::default(),
        )
        .expect("engine");
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 10), 80);
        wait_established(&mut client, &mut engine).await;
        assert_eq!(engine.active_flows(), 1);

        let request = b"GET / HTTP/1.0\r\nHost: example\r\n\r\n";
        client.socket_mut().send_slice(request).expect("send");
        client.socket_mut().close();
        let expected = b"HTTP/1.1 200 OK\r\n\r\nGET / HTTP/1.0\r\nHost: example\r\n\r\n";

        let mut response = Vec::new();
        let mut now = 0_i64;
        for _ in 0..300 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if client.socket().can_recv() {
                let mut buffer = [0_u8; 4096];
                if let Ok(read) = client.socket_mut().recv_slice(&mut buffer) {
                    response.extend_from_slice(&buffer[..read]);
                }
            }
            if response.len() >= expected.len() {
                break;
            }
        }
        assert_eq!(response.as_slice(), expected.as_slice());
        let dialed = targets.lock().expect("lock").clone();
        assert_eq!(
            dialed,
            vec![Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 10)), 80)]
        );

        for _ in 0..100 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if engine.active_flows() == 0 {
                break;
            }
        }
        assert_eq!(engine.active_flows(), 0, "closed flow is reaped");
        let completed = engine.take_completed();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].bytes_up, request.len() as u64);
        assert_eq!(completed[0].bytes_down, expected.len() as u64);
        assert_eq!(
            completed[0].key.destination,
            "203.0.113.10:80".parse().expect("address")
        );
    }

    #[tokio::test]
    async fn terminates_ipv6_tcp_through_dialer_with_accounting() {
        let targets = Arc::new(Mutex::new(Vec::new()));
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::clone(&targets),
            }),
            NetstackConfig::default(),
        )
        .expect("engine");
        let target = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let mut client = TestClient::new_v6(target, 443);
        wait_established(&mut client, &mut engine).await;
        assert_eq!(engine.active_flows(), 1);

        let request = b"GET /v6 HTTP/1.0\r\n\r\n";
        client.socket_mut().send_slice(request).expect("send");
        client.socket_mut().close();
        let expected = b"HTTP/1.1 200 OK\r\n\r\nGET /v6 HTTP/1.0\r\n\r\n";

        let mut response = Vec::new();
        let mut now = 0_i64;
        for _ in 0..300 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if client.socket().can_recv() {
                let mut buffer = [0_u8; 4096];
                if let Ok(read) = client.socket_mut().recv_slice(&mut buffer) {
                    response.extend_from_slice(&buffer[..read]);
                }
            }
            if response.len() >= expected.len() {
                break;
            }
        }
        assert_eq!(response.as_slice(), expected.as_slice());
        assert_eq!(
            targets.lock().expect("lock").clone(),
            vec![Target::new(Host::Ipv6(target), 443)]
        );
        for _ in 0..100 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if engine.active_flows() == 0 {
                break;
            }
        }
        assert_eq!(engine.active_flows(), 0, "closed IPv6 flow is reaped");
        let completed = engine.take_completed();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].bytes_up, request.len() as u64);
        assert_eq!(completed[0].bytes_down, expected.len() as u64);
        assert_eq!(completed[0].key.destination.port(), 443);
    }

    #[tokio::test]
    async fn observer_records_tcp_open_close_and_byte_counters() {
        let observer = Arc::new(RecordingObserver::default());
        let mut engine = TcpTerminator::for_tun(
            Arc::new(EchoDialer {
                targets: Arc::new(Mutex::new(Vec::new())),
            }),
            NetstackConfig::default(),
            Arc::new(Notify::new()),
        )
        .expect("engine")
        .with_observer(Arc::clone(&observer) as Arc<dyn FlowObserver>);
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 13), 80);
        wait_established(&mut client, &mut engine).await;
        assert_eq!(observer.opened.lock().expect("opened").len(), 1);
        assert_eq!(
            observer.opened.lock().expect("opened")[0].1.destination,
            "203.0.113.13:80".parse().expect("destination")
        );

        let request = b"GET /obs HTTP/1.0\r\n\r\n";
        client.socket_mut().send_slice(request).expect("send");
        client.socket_mut().close();
        let mut now = 0_i64;
        for _ in 0..300 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if !observer.closed.lock().expect("closed").is_empty() && engine.active_flows() == 0 {
                break;
            }
        }
        let closed = observer.closed.lock().expect("closed");
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].0, 0);
        assert_eq!(closed[0].1.destination.port(), 80);
        assert_eq!(closed[0].2, request.len() as u64);
        assert!(closed[0].3 > 0);
        assert_eq!(closed[0].4, "eof");
        let decided = observer.decided.lock().expect("decided");
        assert_eq!(decided.len(), 1, "structured route decision is reported");
        assert_eq!(decided[0].0, closed[0].0);
        assert_eq!(decided[0].1.destination, closed[0].1.destination);
        assert_eq!(decided[0].2.outcome, FlowOutcome::Direct);
        assert_eq!(decided[0].2.rule, Some(2));
        assert_eq!(decided[0].2.stage, "domain");
        assert_eq!(decided[0].2.domain.as_deref(), Some("203.0.113.13"));
        drop(decided);
        let metered = observer.metered.lock().expect("metered");
        assert!(!metered.is_empty(), "live byte deltas arrive before close");
        let metered_up: u64 = metered
            .iter()
            .filter(|entry| entry.0 == closed[0].0)
            .map(|entry| entry.2)
            .sum();
        let metered_down: u64 = metered
            .iter()
            .filter(|entry| entry.0 == closed[0].0)
            .map(|entry| entry.3)
            .sum();
        assert_eq!(metered_up, closed[0].2);
        assert_eq!(metered_down, closed[0].3);
        let dialed = observer.dialed.lock().expect("dialed");
        assert_eq!(dialed.len(), 1);
        assert_eq!(dialed[0].1.destination, closed[0].1.destination);
        assert!(
            engine.take_completed().is_empty(),
            "the TUN packet loop must not retain closed flows"
        );
    }

    #[test]
    fn vless_dialer_reports_proxy_decisions_for_tcp_and_udp() {
        let observer = Arc::new(RecordingObserver::default());
        let observer_trait: Arc<dyn FlowObserver> = observer.clone();
        let dialer = ProfileDialer::new(VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: 9,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: None,
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let target = Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 10)), 443);
        let key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40000".parse().expect("client"),
            "203.0.113.10:443".parse().expect("destination"),
        );

        let _tcp = dialer.dial_observed(target.clone(), 41, &key, &observer_trait);
        let _udp = dialer.open_datagram_observed(target, 42, &key, &observer_trait);

        let decided = observer.decided.lock().expect("decided");
        assert_eq!(decided.len(), 2);
        for (index, flow_id) in [41_u64, 42_u64].into_iter().enumerate() {
            assert_eq!(decided[index].0, flow_id);
            assert_eq!(decided[index].1, key);
            assert_eq!(decided[index].2.outcome, FlowOutcome::Proxy);
            assert_eq!(decided[index].2.outbound, "vless");
            assert_eq!(decided[index].2.rule, None);
            assert_eq!(decided[index].2.stage, "final");
            assert_eq!(decided[index].2.domain, None);
        }
    }

    #[tokio::test]
    async fn tun_resource_limits_apply_to_new_tcp_flows() {
        let config = NetstackConfig {
            tcp_buffer: 16 * 1024,
            tcp_queue_chunks: 4,
            poll_interval_ms: 20,
            ..NetstackConfig::default()
        };
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::default(),
            }),
            config,
        )
        .expect("engine");
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 10), 80);
        wait_established(&mut client, &mut engine).await;
        pump(&mut client, &mut engine, 100).await;
        let flow = engine.flows.values().next().expect("flow");
        let socket = engine.sockets.get::<TcpSocket>(flow.socket);
        assert_eq!(socket.recv_capacity(), 16 * 1024);
        assert_eq!(socket.send_capacity(), 16 * 1024);
        assert_eq!(flow.upload_tx.as_ref().expect("upload").max_capacity(), 4);
        assert_eq!(
            flow.download_rx.as_ref().expect("download").max_capacity(),
            12
        );
    }

    #[test]
    fn recognized_download_ring_is_bounded_and_never_smaller_than_default() {
        assert_eq!(bulk_tcp_buffer(16 * 1024), 128 * 1024);
        assert_eq!(bulk_tcp_buffer(64 * 1024), 256 * 1024);
        assert_eq!(bulk_tcp_buffer(256 * 1024), 512 * 1024);
        assert_eq!(bulk_tcp_buffer(usize::MAX), 512 * 1024);
    }

    #[test]
    fn invalid_tun_queue_or_timer_is_rejected_before_startup() {
        for mib in [0, 1, 4, 8, 16, 2, usize::MAX] {
            let config = NetstackConfig {
                stream_buffer_mib: mib,
                ..Default::default()
            };
            let engine = TcpTerminator::new(Arc::new(FailingDialer), config);
            if matches!(mib, 0 | 1 | 4 | 8 | 16) {
                assert_eq!(engine.unwrap().download_pool.available_permits(), mib * 128);
            } else {
                assert!(matches!(engine, Err(NetstackError::InvalidConfig(_))));
            }
        }
        for (tcp_queue_chunks, poll_interval_ms) in [(0, 10), (33, 10), (32, 0), (32, 21)] {
            let config = NetstackConfig {
                tcp_queue_chunks,
                poll_interval_ms,
                ..NetstackConfig::default()
            };
            assert!(matches!(
                TcpTerminator::new(Arc::new(FailingDialer), config),
                Err(NetstackError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn rejects_an_ipv6_prefix_above_128() {
        let config = NetstackConfig {
            local_prefix_v6: 129,
            ..NetstackConfig::default()
        };
        assert!(matches!(
            TcpTerminator::new(Arc::new(FailingDialer), config),
            Err(NetstackError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn a_failed_dial_resets_the_client_flow_and_releases_it() {
        let observer = Arc::new(RecordingObserver::default());
        let mut engine = TcpTerminator::new(Arc::new(FailingDialer), NetstackConfig::default())
            .expect("engine")
            .with_observer(Arc::clone(&observer) as Arc<dyn FlowObserver>);
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 11), 443);
        wait_established(&mut client, &mut engine).await;
        let mut now = 0_i64;
        for _ in 0..100 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if client.socket().state() == tcp::State::Closed && engine.active_flows() == 0 {
                break;
            }
        }
        assert_eq!(client.socket().state(), tcp::State::Closed);
        assert_eq!(engine.active_flows(), 0);
        let completed = engine.take_completed();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].bytes_up + completed[0].bytes_down, 0);
        let failed = observer.dial_failed.lock().expect("dial_failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].2.contains("mock dial failed"), "{failed:?}");
    }

    #[tokio::test]
    async fn shutdown_aborts_tasks_and_removes_sockets() {
        let dropped = Arc::new(AtomicBool::new(false));
        let mut engine = TcpTerminator::new(
            Arc::new(TrackedDialer {
                dropped: Arc::clone(&dropped),
            }),
            NetstackConfig::default(),
        )
        .expect("engine");
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 12), 8080);
        wait_established(&mut client, &mut engine).await;
        let mut now = 0_i64;
        for _ in 0..20 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
        }
        assert_eq!(engine.active_flows(), 1);
        engine.shutdown();
        assert_eq!(engine.active_flows(), 0);
        assert!(engine.poll_at(now).is_empty());
        tokio::task::yield_now().await;
        assert!(dropped.load(Ordering::SeqCst), "outbound stream is dropped");
        assert!(engine.ingress_packet(&[0_u8; 20]).is_ok());
        assert!(engine.poll_at(now).is_empty());
    }

    #[tokio::test]
    async fn run_loop_exits_when_the_mock_tun_closes() {
        let (tun, handle) = crate::tun::MockTun::pair("tun0", 1420);
        drop(handle);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run_flow_loop(tun, Arc::new(FailingDialer), NetstackConfig::default()),
        )
        .await
        .expect("loop exits promptly");
        assert!(result.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn run_flow_loop_relays_tcp_before_the_next_tick() {
        let (tun, mut handle) = crate::tun::MockTun::pair("tun0", 1420);
        let loop_task = tokio::spawn(run_flow_loop(
            tun,
            Arc::new(EchoDialer {
                targets: Arc::new(Mutex::new(Vec::new())),
            }),
            NetstackConfig::default(),
        ));
        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 10), 80);
        client.poll(0);
        handle
            .inbound
            .send(client.device.tx.pop_front().expect("SYN"))
            .await
            .expect("inject SYN");
        let syn_ack = tokio::time::timeout(Duration::from_secs(1), handle.outbound.recv())
            .await
            .expect("SYN-ACK timeout")
            .expect("SYN-ACK");
        client.device.rx.push_back(syn_ack);
        client.poll(0);

        client
            .socket_mut()
            .send_slice(b"request")
            .expect("send data");
        client.socket_mut().close();
        client.poll(0);
        let started = tokio::time::Instant::now();
        while let Some(packet) = client.device.tx.pop_front() {
            handle.inbound.send(packet).await.expect("inject request");
        }
        let expected = b"HTTP/1.1 200 OK\r\n\r\nrequest";
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            while response.len() < expected.len() {
                let packet = handle.outbound.recv().await.expect("response packet");
                client.device.rx.push_back(packet);
                client.poll(0);
                if client.socket().can_recv() {
                    client
                        .socket_mut()
                        .recv(|data| {
                            response.extend_from_slice(data);
                            (data.len(), ())
                        })
                        .expect("read response");
                }
            }
        })
        .await
        .expect("response timeout");
        assert_eq!(response, expected);
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "reply waited for a timer"
        );
        drop(handle.inbound);
        loop_task
            .await
            .expect("packet loop joined")
            .expect("packet loop exited");
    }

    #[tokio::test]
    async fn listeners_are_scoped_to_their_destination_address() {
        let targets = Arc::new(Mutex::new(Vec::new()));
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::clone(&targets),
            }),
            NetstackConfig::default(),
        )
        .expect("engine");
        let mut stale_syn = vec![0_u8; 40];
        stale_syn[0] = 0x45;
        stale_syn[2..4].copy_from_slice(&40_u16.to_be_bytes());
        stale_syn[8] = 64;
        stale_syn[9] = 6;
        stale_syn[12..16].copy_from_slice(&[10, 0, 0, 2]);
        stale_syn[16..20].copy_from_slice(&[203, 0, 113, 10]);
        stale_syn[20..22].copy_from_slice(&45_000_u16.to_be_bytes());
        stale_syn[22..24].copy_from_slice(&443_u16.to_be_bytes());
        stale_syn[32] = 0x50;
        stale_syn[33] = 0x02;
        engine
            .ingress_packet(&stale_syn)
            .expect("stale SYN ingress");
        assert!(engine.poll_at(0).is_empty());
        assert_eq!(engine.active_flows(), 1);

        let mut client = TestClient::new(Ipv4Addr::new(203, 0, 113, 11), 443);
        wait_established(&mut client, &mut engine).await;
        let mut now = 0_i64;
        for _ in 0..20 {
            pump(&mut client, &mut engine, now).await;
            now += 10;
            if !targets.lock().expect("targets lock").is_empty() {
                break;
            }
        }
        let dialed = targets.lock().expect("targets lock");
        assert!(
            dialed.iter().any(|target| {
                matches!(
                    &target.host,
                    Host::Ipv4(address) if *address == Ipv4Addr::new(203, 0, 113, 11)
                ) && target.port == 443
            }),
            "expected the live destination to be dialed, saw {dialed:?}"
        );
        assert!(
            !dialed.iter().any(|target| {
                matches!(
                    &target.host,
                    Host::Ipv4(address) if *address == Ipv4Addr::new(203, 0, 113, 10)
                )
            }),
            "stale listener target must not be dialed for another destination: {dialed:?}"
        );
    }

    #[test]
    fn udp_never_enters_the_tcp_only_interface() {
        let mut engine =
            TcpTerminator::new(Arc::new(FailingDialer), NetstackConfig::default()).expect("engine");
        for (version, offset) in [(0x45, 9), (0x60, 6)] {
            let mut packet = [0; 48];
            packet[0] = version;
            packet[offset] = 17;
            engine.ingress_packet(&packet).unwrap();
            assert!(engine.device.rx.is_empty());
            packet[offset] = 6;
            engine.ingress_packet(&packet).unwrap();
            assert_eq!(engine.device.rx.pop_front().unwrap(), packet);
        }
    }

    #[test]
    fn tcp_header_parser_reads_ipv4_and_ipv6_and_ignores_other_packets() {
        let mut ipv4 = vec![0_u8; 40];
        ipv4[0] = 0x45;
        ipv4[9] = 6;
        ipv4[12..16].copy_from_slice(&[10, 0, 0, 2]);
        ipv4[16..20].copy_from_slice(&[203, 0, 113, 10]);
        ipv4[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
        ipv4[22..24].copy_from_slice(&80_u16.to_be_bytes());
        ipv4[33] = 0x02;
        let header = parse_tcp_header(&ipv4).expect("IPv4 header");
        assert_eq!(header.client, "10.0.0.2:40000".parse().expect("client"));
        assert_eq!(header.target, "203.0.113.10:80".parse().expect("target"));
        assert!(header.syn && !header.ack);

        let mut ipv6 = vec![0_u8; 60];
        ipv6[0] = 0x60;
        ipv6[6] = 6;
        ipv6[8] = 0x20;
        ipv6[9] = 0x01;
        ipv6[24] = 0x20;
        ipv6[25] = 0x01;
        ipv6[40..42].copy_from_slice(&50000_u16.to_be_bytes());
        ipv6[42..44].copy_from_slice(&443_u16.to_be_bytes());
        ipv6[53] = 0x02;
        let header = parse_tcp_header(&ipv6).expect("IPv6 header");
        assert_eq!(header.client.port(), 50000);
        assert_eq!(header.target.port(), 443);

        assert!(parse_tcp_header(&[0_u8; 4]).is_none());
        ipv4[9] = 17;
        assert!(parse_tcp_header(&ipv4).is_none());
    }
}
