//! Userspace flow termination for the client TUN (smoltcp TCP per ADR-0013, UDP relay per
//! ADR-0018).
//!
//! The engine accepts any TCP destination with smoltcp AnyIP and a configured client
//! subnet, creates a listener for each new SYN tuple, and once the handshake completes
//! dials the target through the configured [`FlowDialer`]. A bounded channel pair bridges
//! each smoltcp socket to the outbound byte stream: upload bytes go to the dialer, remote
//! EOF maps to the outbound writer shutdown (half-close), outbound read EOF maps to a TCP
//! FIN, and dial/IO failures abort the TCP connection. Every flow is accounted in the
//! [`FlowTable`] and reported in [`FlowSummary`] when reaped.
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

use ordonnanz_core::{FlowId, Host, Target};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::connector::{OutboundConfig, connect_outbound, connect_outbound_udp};
use crate::datagrams::{DatagramHalves, DatagramTerminator};
use crate::flows::{FlowKey, FlowTable, Transport};
#[cfg(test)]
use crate::outbound::VlessOutboundConfig;
use crate::outbound::{OutboundError, OutboundIo};
use crate::tun::{BoxFuture, TunDevice};

const CHANNEL_CHUNK: usize = 16 * 1024;
const PUMP_CHUNK: usize = 8192;
const CHANNEL_CAPACITY: usize = 32;
const DEFAULT_TCP_BUFFER: usize = 64 * 1024;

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
    config: OutboundConfig,
}

impl ProfileDialer {
    /// Build a dialer from a parsed outbound configuration.
    pub fn new(config: impl Into<OutboundConfig>) -> Self {
        Self {
            config: config.into(),
        }
    }
}

impl FlowDialer for ProfileDialer {
    fn dial(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        let config = self.config.clone();
        Box::pin(async move { connect_outbound(&config, target).await })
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
    /// Maximum concurrent TCP flows (and separately UDP flows); excess SYN tuples
    /// get a reset from smoltcp and excess UDP flows evict the least-recently-seen mapping.
    pub max_flows: usize,
    /// Per-socket receive and transmit ring size.
    pub tcp_buffer: usize,
    /// Maximum queued chunks per TCP direction.
    pub tcp_queue_chunks: usize,
    /// Periodic TUN wakeup interval. Incoming packets also trigger a poll.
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

/// Receives bounded flow lifecycle callbacks for tracing without payload access.
///
/// TCP flow ids are the shared raw `FlowId` values; UDP ids set the high bit so TCP and
/// UDP spans cannot collide in one flow loop. Callbacks must not block for long or retain
/// payload data.
pub trait FlowObserver: Send + Sync {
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
    Data(Vec<u8>),
    Finished,
    Failed(String),
}

struct FlowEntry {
    id: FlowId,
    socket: SocketHandle,
    target: Target,
    dial_started: bool,
    upload_tx: Option<mpsc::Sender<UploadMsg>>,
    download_rx: Option<mpsc::Receiver<DownloadMsg>>,
    pending_download: Option<(Vec<u8>, usize)>,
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
    completed: Vec<FlowSummary>,
    dialer: Arc<dyn FlowDialer>,
    config: NetstackConfig,
    observer: Option<Arc<dyn FlowObserver>>,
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
        let table = FlowTable::new(config.max_flows);
        Ok(Self {
            iface,
            device,
            sockets,
            flows: HashMap::new(),
            table,
            completed: Vec::new(),
            dialer,
            config,
            observer: None,
            started: std::time::Instant::now(),
            shutting_down: false,
        })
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
        std::mem::take(&mut self.completed)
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
                if !self.flows.contains_key(&key) && self.flows.len() < self.config.max_flows {
                    self.create_listener(&key, header.target)?;
                }
            }
        }
        self.device.rx.push_back(packet.to_vec());
        Ok(())
    }

    fn create_listener(&mut self, key: &FlowKey, target: SocketAddr) -> Result<(), NetstackError> {
        let rx = tcp::SocketBuffer::new(vec![0_u8; self.config.tcp_buffer]);
        let tx = tcp::SocketBuffer::new(vec![0_u8; self.config.tcp_buffer]);
        let mut socket = TcpSocket::new(rx, tx);
        socket.set_nagle_enabled(false);
        socket
            .listen(IpListenEndpoint {
                addr: Some(IpAddress::from(target.ip())),
                port: target.port(),
            })
            .map_err(|error| NetstackError::Listen(error.to_string()))?;
        let handle = self.sockets.add(socket);
        let flow = self.table.get_or_insert(key.clone());
        let host = match target.ip() {
            IpAddr::V4(address) => Host::Ipv4(address),
            IpAddr::V6(address) => Host::Ipv6(address),
        };
        let target = Target::new(host, target.port());
        self.flows.insert(
            key.clone(),
            FlowEntry {
                id: flow.id,
                socket: handle,
                target,
                dial_started: false,
                upload_tx: None,
                download_rx: None,
                pending_download: None,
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
        if let Some(observer) = &self.observer {
            observer.opened(flow.id.as_u64(), key);
        }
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
        let now = SmolInstant::from_millis(now_ms);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.pump_flows();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.pump_flows();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.reap_flows();
        self.device.tx.drain(..).collect()
    }

    fn pump_flows(&mut self) {
        let dialer = &self.dialer;
        let observer = &self.observer;
        for (key, flow) in &mut self.flows {
            let socket = self.sockets.get_mut::<TcpSocket>(flow.socket);
            let state = socket.state();
            if matches!(state, tcp::State::Listen | tcp::State::SynReceived) {
                continue;
            }
            if !flow.dial_started {
                flow.dial_started = true;
                let (upload_tx, upload_rx) = mpsc::channel(self.config.tcp_queue_chunks);
                let (download_tx, download_rx) = mpsc::channel(self.config.tcp_queue_chunks);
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
                    download_tx,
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
                        Ok(DownloadMsg::Data(chunk)) => flow.pending_download = Some((chunk, 0)),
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
            self.completed.push(FlowSummary {
                id: flow.id,
                key,
                bytes_up: flow.bytes_up,
                bytes_down: flow.bytes_down,
            });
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
        self.table = FlowTable::new(self.config.max_flows);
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
    let mut engine = TcpTerminator::new(Arc::clone(&dialer), config.clone())?;
    if let Some(observer) = &observer {
        engine = engine.with_observer(Arc::clone(observer));
    }
    let mut datagrams = DatagramTerminator::new(
        dialer,
        config.mtu,
        config.max_flows,
        Duration::from_secs(config.udp_idle_secs),
    )
    .map_err(NetstackError::InvalidConfig)?;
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
            _ = tick.tick() => {}
        }
        for packet in engine.poll() {
            tun.write_packet(&packet).await?;
        }
        for packet in datagrams.poll() {
            tun.write_packet(&packet).await?;
        }
    }
    engine.shutdown();
    datagrams.shutdown();
    Ok(())
}

async fn run_outbound(
    dial: BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>>,
    mut upload_rx: mpsc::Receiver<UploadMsg>,
    download_tx: mpsc::Sender<DownloadMsg>,
    observer: Option<Arc<dyn FlowObserver>>,
    flow_id: u64,
    key: FlowKey,
) {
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
            let _ = download_tx
                .send(DownloadMsg::Failed(error.to_string()))
                .await;
            return;
        }
    };
    let (mut reader, mut writer) = tokio::io::split(outbound);
    let upload = async move {
        loop {
            match upload_rx.recv().await {
                Some(UploadMsg::Data(chunk)) => {
                    if writer.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                Some(UploadMsg::Finish) | None => {
                    let _ = writer.flush().await;
                    let _ = writer.shutdown().await;
                    return;
                }
            }
        }
    };
    let download = async {
        let mut buffer = [0_u8; PUMP_CHUNK];
        loop {
            match reader.read(&mut buffer).await {
                Ok(0) => {
                    let _ = download_tx.send(DownloadMsg::Finished).await;
                    return;
                }
                Ok(read) => {
                    if download_tx
                        .send(DownloadMsg::Data(buffer[..read].to_vec()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) => {
                    let _ = download_tx
                        .send(DownloadMsg::Failed(error.to_string()))
                        .await;
                    return;
                }
            }
        }
    };
    tokio::join!(upload, download);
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
                    .try_send(DownloadMsg::Data(vec![(queued % 251) as u8; PUMP_CHUNK]))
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
        let mut engine = TcpTerminator::new(
            Arc::new(EchoDialer {
                targets: Arc::new(Mutex::new(Vec::new())),
            }),
            NetstackConfig::default(),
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
    }

    #[test]
    fn vless_dialer_reports_proxy_decisions_for_tcp_and_udp() {
        let observer = Arc::new(RecordingObserver::default());
        let observer_trait: Arc<dyn FlowObserver> = observer.clone();
        let dialer = ProfileDialer::new(VlessOutboundConfig {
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
            4
        );
    }

    #[test]
    fn invalid_tun_queue_or_timer_is_rejected_before_startup() {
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
