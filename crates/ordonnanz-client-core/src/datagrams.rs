//! Userspace UDP datagram relay for the client TUN (ADR-0018).
//!
//! Each five-tuple maps to one bounded outbound datagram association. Ingress IPv4/IPv6 UDP
//! packets are parsed without fragmentation support, their payload is sent through the
//! association, and replies are rebuilt as checksummed IP/UDP packets for the client. Flow
//! creation, queued replies and channels are bounded; ordinary idle or failed flows are removed and
//! aborted. Payload bytes and credentials are never logged.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ordonnanz_core::{Host, Target};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::flows::{AppFocus, DownloadPace, FlowKey, FocusSignal, ReplyClass, Transport};
use crate::netstack::{Admission, AdmissionQueue, FlowDialer, FlowObserver, reserve_size};
use crate::outbound::OutboundError;
use crate::tun::BoxFuture;

const CHANNEL_CAPACITY: usize = 32;
// Small, per-association headroom for brief game bursts. Never wait on a full
// upload queue in the shared TUN reader or reorder older datagrams.
const GAME_HEADROOM: usize = 8;
const MAX_QUEUED_PACKETS: usize = 256;

/// One direction of a UDP association.
pub trait DatagramSender: Send {
    /// Send one UDP payload toward the association's destination.
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>>;
}

/// One direction of a UDP association.
pub trait DatagramReceiver: Send {
    /// Receive one UDP payload from the association.
    fn recv_datagram<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<u8>, OutboundError>>;
}

/// Concurrent sending and receiving halves of one UDP association.
pub type DatagramHalves = (Box<dyn DatagramSender>, Box<dyn DatagramReceiver>);

// Timestamp replies at receipt. A delayed poll must not extend an idle
// association's lifetime just because it has not sampled the counters yet.
struct UdpReceived {
    opened: Instant,
    last_ns: AtomicU64,
    bytes: AtomicU64,
}

impl UdpReceived {
    fn record(&self, now: Instant, bytes: u64) {
        let ns = now.saturating_duration_since(self.opened).as_nanos();
        self.last_ns
            .store(u64::try_from(ns).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn last_seen(&self) -> Instant {
        self.opened + Duration::from_nanos(self.last_ns.load(Ordering::Relaxed))
    }
}

#[derive(Default)]
struct IdleOwner {
    check: Option<tokio::sync::oneshot::Receiver<Option<bool>>>,
    retry_at: Option<Instant>,
    missing: bool,
}

impl IdleOwner {
    // Silence alone cannot distinguish a lobby from an abandoned UDP socket.
    fn gone(&mut self, now: Instant, observer: &dyn FlowObserver, id: u64) -> bool {
        if let Some(check) = self.check.as_mut() {
            use tokio::sync::oneshot::error::TryRecvError;
            let result = match check.try_recv() {
                Ok(value) => value,
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Closed) => None,
            };
            self.check = None;
            if result == Some(false) && self.missing {
                return true;
            }
            self.missing = result == Some(false);
            // Separate misses beyond the platform resolver's two-second cache.
            self.retry_at = Some(now + Duration::from_secs(if self.missing { 3 } else { 30 }));
        }
        if self.retry_at.is_none_or(|at| now >= at) {
            self.check = observer.udp_owner_present(id);
            self.retry_at = Some(now + Duration::from_secs(5));
        }
        false
    }
}

struct UdpFlowEntry {
    idle_owner: Option<Box<IdleOwner>>,
    span_id: u64,
    sender: mpsc::Sender<Vec<u8>>,
    alive: Arc<AtomicBool>,
    last_seen: Instant,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<UdpReceived>,
    gaming: Option<tokio::sync::watch::Receiver<Option<bool>>>,
    game_batch: bool,
    focus: Option<Arc<FocusSignal>>,
    focus_batch: AppFocus,
    protected: Option<Arc<AtomicBool>>,
    interactive: Option<Arc<AtomicBool>>,
    chat_batch: bool,
    pace: DownloadPace,
    sampled_bytes: u64,
    task: JoinHandle<()>,
}

/// Bounded per-five-tuple UDP relay over a [`FlowDialer`].
pub struct DatagramTerminator {
    dialer: Arc<dyn FlowDialer>,
    mtu: usize,
    max_flows: usize,
    pending: AdmissionQueue,
    idle: Duration,
    flows: HashMap<FlowKey, UdpFlowEntry>,
    output: mpsc::Sender<Vec<u8>>,
    replies: mpsc::Receiver<Vec<u8>>,
    reply_ready: Option<Arc<Notify>>,
    observer: Option<Arc<dyn FlowObserver>>,
    next_id: u64,
    adaptive_jitter: bool,
    upload_first: bool,
}

impl DatagramTerminator {
    /// Build a UDP relay with a bounded flow table and idle expiry.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an unsupported MTU, zero flow limit or zero idle
    /// timeout.
    pub fn new(
        dialer: Arc<dyn FlowDialer>,
        mtu: usize,
        max_flows: usize,
        idle: Duration,
    ) -> Result<Self, String> {
        if !(576..=9216).contains(&mtu) {
            return Err(format!("MTU {mtu} is outside 576..=9216"));
        }
        if max_flows == 0 {
            return Err("max_flows must be greater than zero".to_string());
        }
        if idle.is_zero() {
            return Err("UDP idle timeout must be greater than zero".to_string());
        }
        let (output, replies) = mpsc::channel(MAX_QUEUED_PACKETS);
        Ok(Self {
            dialer,
            mtu,
            max_flows,
            pending: AdmissionQueue::default(),
            idle,
            flows: HashMap::new(),
            output,
            replies,
            reply_ready: None,
            observer: None,
            next_id: 0,
            adaptive_jitter: true,
            upload_first: true,
        })
    }

    /// Attach a lifecycle observer for tracing; UDP span ids set the high bit.
    pub fn with_observer(mut self, observer: Arc<dyn FlowObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Match the tunnel's segment detection mode for UDP replies.
    pub(crate) fn with_adaptive_jitter(mut self, enabled: bool) -> Self {
        self.adaptive_jitter = enabled;
        self
    }

    /// Match the configured transfer order when both halves are ready.
    pub(crate) fn with_upload_first(mut self, enabled: bool) -> Self {
        self.upload_first = enabled;
        self
    }

    /// Wake the shared TUN packet loop as replies arrive. Notify coalesces pending wakes.
    pub(crate) fn with_reply_notification(mut self, reply_ready: Arc<Notify>) -> Self {
        self.reply_ready = Some(reply_ready);
        self
    }

    /// Number of live UDP flow entries.
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Feed one raw IP packet; non-UDP or malformed packets are ignored.
    pub fn ingress_packet(&mut self, packet: &[u8]) {
        self.ingress_checked(packet, None);
    }

    fn ingress_checked(&mut self, packet: &[u8], checked: Option<Admission>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Some(parsed) = parse_udp_packet(packet) else {
            return;
        };
        let key = FlowKey::new(Transport::Udp, parsed.source, parsed.destination);
        let now = Instant::now();
        if let Some(entry) = self.flows.get_mut(&key) {
            if entry.alive.load(Ordering::SeqCst) {
                if entry.sender.capacity() <= GAME_HEADROOM && !entry.game_batch {
                    return;
                }
                match entry.sender.try_send(parsed.payload.to_vec()) {
                    Ok(()) => {
                        entry.last_seen = now;
                        entry.pace.request(now, parsed.payload.len());
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        entry.alive.store(false, Ordering::SeqCst);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
                return;
            }
        }
        if let Some(old) = self.flows.remove(&key) {
            self.report_closed(&key, &old, "error");
            old.alive.store(false, Ordering::SeqCst);
            old.task.abort();
        }
        self.sweep(now);
        if checked.is_none()
            && (self.pending.contains(&key)
                || (self.flows.len() >= self.max_flows
                    && self.flows.len()
                        < self.max_flows.saturating_add(reserve_size(self.max_flows))))
            && packet.len() <= self.mtu
            && self.pending.defer(self.observer.as_deref(), &key, packet)
        {
            return;
        }
        let class = checked.unwrap_or(Admission::Ordinary);
        let limit = self.max_flows.saturating_add(class.extra(self.max_flows));
        if self.flows.len() >= limit && !self.evict_oldest() {
            return;
        }
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY + GAME_HEADROOM);
        let alive = Arc::new(AtomicBool::new(true));
        let target = Target::new(
            host_from_ip(parsed.destination.ip()),
            parsed.destination.port(),
        );
        let span_id = (1_u64 << 63) | self.next_id;
        self.next_id = self.next_id.wrapping_add(1) & ((1_u64 << 63) - 1);
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(UdpReceived {
            opened: now,
            last_ns: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        });
        let mut pace = DownloadPace::new(self.adaptive_jitter)
            .with_domain(self.dialer.cached_domain(parsed.destination.ip()));
        pace.account_upload(now, parsed.payload.len());
        let gaming = self.observer.as_ref().and_then(|observer| {
            observer.opened(span_id, &key);
            observer.gaming(span_id)
        });
        let interactive = self
            .observer
            .as_ref()
            .and_then(|o| o.interactive_udp(span_id));
        let task = handle.spawn(run_udp_flow(
            Arc::clone(&self.dialer),
            target,
            parsed.source,
            parsed.destination,
            parsed.payload.to_vec(),
            self.upload_first,
            receiver,
            self.output.clone(),
            self.reply_ready.clone(),
            self.mtu,
            Arc::clone(&alive),
            Arc::clone(&bytes_up),
            Arc::clone(&bytes_down),
            self.observer.clone(),
            span_id,
            key.clone(),
        ));
        self.flows.insert(
            key.clone(),
            UdpFlowEntry {
                idle_owner: None,
                span_id,
                sender,
                alive,
                last_seen: now,
                bytes_up,
                bytes_down,
                interactive,
                protected: self
                    .observer
                    .as_ref()
                    .and_then(|o| o.udp_protection(span_id, class)),
                chat_batch: false,
                focus: self.observer.as_ref().and_then(|o| o.app_focus(span_id)),
                focus_batch: AppFocus::Standard,
                game_batch: gaming.as_ref().is_some_and(|rx| *rx.borrow() == Some(true)),
                gaming,
                pace,
                sampled_bytes: 0,
                task,
            },
        );
    }

    /// Drain queued reply packets and expire idle or failed flows.
    pub fn poll(&mut self) -> Vec<Vec<u8>> {
        self.sweep(Instant::now());
        for (_, class, packets) in self.pending.ready() {
            for packet in packets {
                self.ingress_checked(&packet, Some(class));
            }
        }
        // Snapshot the batch so a busy producer cannot monopolize the packet loop.
        let ready = self.replies.len();
        let mut packets = Vec::with_capacity(ready);
        for _ in 0..ready {
            let Ok(packet) = self.replies.try_recv() else {
                break;
            };
            packets.push(packet);
        }
        packets
    }

    /// Classify a return packet against the last poll's snapshot for its association.
    pub(crate) fn reply_class(&self, packet: &[u8], now: std::time::Instant) -> ReplyClass {
        let Some(reply) = parse_udp_packet(packet) else {
            return ReplyClass::Normal;
        };
        let key = FlowKey::new(Transport::Udp, reply.destination, reply.source);
        self.flows.get(&key).map_or(ReplyClass::Normal, |entry| {
            if entry.game_batch {
                ReplyClass::Gaming
            } else if entry.chat_batch {
                ReplyClass::Interactive
            } else {
                entry.pace.focused_reply(now, entry.focus_batch)
            }
        })
    }

    /// Abort every flow task and discard queued replies.
    pub fn shutdown(&mut self) {
        self.pending = AdmissionQueue::default();
        let flows: Vec<(FlowKey, UdpFlowEntry)> = self.flows.drain().collect();
        for (key, entry) in flows {
            self.report_closed(&key, &entry, "shutdown");
            entry.alive.store(false, Ordering::SeqCst);
            entry.task.abort();
        }
        // Isolate any senders still winding down from a subsequent session.
        (self.output, self.replies) = mpsc::channel(MAX_QUEUED_PACKETS);
    }

    fn report_closed(&self, key: &FlowKey, entry: &UdpFlowEntry, reason: &str) {
        if let Some(observer) = &self.observer {
            observer.closed(
                entry.span_id,
                key,
                entry.bytes_up.load(Ordering::Relaxed),
                entry.bytes_down.bytes.load(Ordering::Relaxed),
                reason,
            );
        }
    }

    fn sweep(&mut self, now: Instant) {
        let idle = self.idle;
        let mut closed = Vec::new();
        self.flows.retain(|key, entry| {
            entry.chat_batch = entry
                .interactive
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
            entry.focus_batch = entry
                .focus
                .as_ref()
                .map_or(AppFocus::Standard, |hint| hint.get());
            // Keep every packet of this flow in the same FIFO throughout a poll.
            if let Some(rx) = &mut entry.gaming {
                if rx.has_changed().unwrap_or(true) {
                    entry.game_batch = *rx.borrow_and_update() == Some(true);
                }
            }
            let received = entry.bytes_down.bytes.load(Ordering::Relaxed);
            let delta = received.saturating_sub(entry.sampled_bytes);
            // Receive-only traffic still owns a live association. Do not refresh
            // this timer for an upload discarded by queue pressure.
            entry.last_seen = entry.last_seen.max(entry.bytes_down.last_seen());
            entry.pace.record(now, delta);
            entry.sampled_bytes = received;
            let alive = entry.alive.load(Ordering::SeqCst);
            let fresh = now.saturating_duration_since(entry.last_seen) <= idle;
            let protected = entry
                .protected
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
            if fresh {
                // Activity invalidates a delayed negative result from an earlier quiet period.
                entry.idle_owner = None;
            } else if alive && protected {
                let Some(observer) = self.observer.as_deref() else {
                    return true;
                };
                if !entry.idle_owner.get_or_insert_with(Default::default).gone(
                    now,
                    observer,
                    entry.span_id,
                ) {
                    return true;
                }
            }
            if !alive || !fresh {
                entry.alive.store(false, Ordering::SeqCst);
                entry.task.abort();
                closed.push((
                    key.clone(),
                    entry.span_id,
                    entry.bytes_up.load(Ordering::Relaxed),
                    entry.bytes_down.bytes.load(Ordering::Relaxed),
                    if !alive {
                        "error"
                    } else if protected {
                        "owner-closed"
                    } else {
                        "idle"
                    },
                ));
                false
            } else {
                true
            }
        });
        if let Some(observer) = &self.observer {
            for (key, span_id, bytes_up, bytes_down, reason) in closed {
                observer.closed(span_id, &key, bytes_up, bytes_down, reason);
            }
        }
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(key) = self
            .flows
            .iter()
            .filter(|(_, entry)| {
                !entry.game_batch
                    && !entry
                        .protected
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Relaxed))
            })
            .min_by_key(|(_, entry)| {
                (
                    entry.chat_batch && entry.last_seen.elapsed() <= Duration::from_secs(2),
                    entry.last_seen,
                )
            })
            .map(|(key, _)| key.clone())
        else {
            return false;
        };
        if let Some(entry) = self.flows.remove(&key) {
            self.report_closed(&key, &entry, "evicted");
            entry.alive.store(false, Ordering::SeqCst);
            entry.task.abort();
        }
        true
    }
}

impl Drop for DatagramTerminator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn host_from_ip(ip: IpAddr) -> Host {
    match ip {
        IpAddr::V4(address) => Host::Ipv4(address),
        IpAddr::V6(address) => Host::Ipv6(address),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_flow(
    dialer: Arc<dyn FlowDialer>,
    target: Target,
    source: SocketAddr,
    destination: SocketAddr,
    first: Vec<u8>,
    upload_first: bool,
    mut queue: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Vec<u8>>,
    reply_ready: Option<Arc<Notify>>,
    mtu: usize,
    alive: Arc<AtomicBool>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<UdpReceived>,
    observer: Option<Arc<dyn FlowObserver>>,
    span_id: u64,
    key: FlowKey,
) {
    let opening = match &observer {
        Some(observer) => dialer.open_datagram_observed(target, span_id, &key, observer),
        None => dialer.open_datagram(target),
    };
    let (mut sender, mut receiver) = match opening.await {
        Ok(halves) => {
            if let Some(observer) = &observer {
                observer.dialed(span_id, &key);
            }
            halves
        }
        Err(error) => {
            if let Some(observer) = &observer {
                observer.dial_failed(span_id, &key, &error.to_string());
            }
            alive.store(false, Ordering::SeqCst);
            return;
        }
    };
    if sender.send_datagram(&first).await.is_err() {
        alive.store(false, Ordering::SeqCst);
        return;
    }
    let first_delta = first.len() as u64;
    drop(first);
    bytes_up.fetch_add(first_delta, Ordering::Relaxed);
    if let Some(observer) = &observer {
        observer.metered(span_id, &key, first_delta, 0);
    }
    let upload = async {
        let mut sent = 0;
        while let Some(payload) = queue.recv().await {
            if sender.send_datagram(&payload).await.is_err() {
                break;
            }
            let delta = payload.len() as u64;
            bytes_up.fetch_add(delta, Ordering::Relaxed);
            if let Some(observer) = &observer {
                observer.metered(span_id, &key, delta, 0);
            }
            sent += 1;
            if sent == 16 {
                sent = 0;
                tokio::task::yield_now().await;
            }
        }
    };
    let download = async {
        let mut received = 0;
        loop {
            let Ok(payload) = receiver.recv_datagram().await else {
                break;
            };
            let delta = payload.len() as u64;
            bytes_down.record(Instant::now(), delta);
            if let Some(observer) = &observer {
                observer.metered(span_id, &key, 0, delta);
            }
            let packet = build_udp_response(source, destination, &payload, mtu);
            drop(payload);
            if let Some(packet) = packet {
                // Pause only this receive half. Its upload half can still relay acknowledgments.
                if output.send(packet).await.is_err() {
                    break;
                }
                if let Some(reply_ready) = &reply_ready {
                    reply_ready.notify_one();
                }
            }
            if !upload_first {
                received += 1;
                if received == 16 {
                    received = 0;
                    tokio::task::yield_now().await;
                }
            }
        }
    };
    if upload_first {
        tokio::select! {
            biased;
            _ = upload => {}
            _ = download => {}
        }
    } else {
        tokio::select! {
            biased;
            _ = download => {}
            _ = upload => {}
        }
    }
    alive.store(false, Ordering::SeqCst);
}

struct ParsedUdp<'a> {
    source: SocketAddr,
    destination: SocketAddr,
    payload: &'a [u8],
}

fn parse_udp_packet(packet: &[u8]) -> Option<ParsedUdp<'_>> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            if packet.len() < 28 {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len + 8 || packet[9] != 17 {
                return None;
            }
            let fragments = u16::from_be_bytes([packet[6], packet[7]]);
            if fragments & 0x3fff != 0 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len != 0 && total_len > packet.len() {
                return None;
            }
            let end = if total_len == 0 {
                packet.len()
            } else {
                total_len
            };
            if end < header_len + 8 {
                return None;
            }
            let source = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let destination = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            parse_udp_at(packet, header_len, end, source, destination)
        }
        Some(6) => {
            if packet.len() < 48 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len < 8 || packet[6] != 17 {
                return None;
            }
            let end = 40 + payload_len;
            if end > packet.len() {
                return None;
            }
            let mut source_bytes = [0_u8; 16];
            source_bytes.copy_from_slice(&packet[8..24]);
            let mut destination_bytes = [0_u8; 16];
            destination_bytes.copy_from_slice(&packet[24..40]);
            let source = IpAddr::V6(Ipv6Addr::from(source_bytes));
            let destination = IpAddr::V6(Ipv6Addr::from(destination_bytes));
            parse_udp_at(packet, 40, end, source, destination)
        }
        _ => None,
    }
}

fn parse_udp_at<'a>(
    packet: &'a [u8],
    offset: usize,
    end: usize,
    source: IpAddr,
    destination: IpAddr,
) -> Option<ParsedUdp<'a>> {
    if end < offset + 8 || end > packet.len() {
        return None;
    }
    let source_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let destination_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
    if source_port == 0 || destination_port == 0 || udp_len < 8 || offset + udp_len > end {
        return None;
    }
    Some(ParsedUdp {
        source: SocketAddr::new(source, source_port),
        destination: SocketAddr::new(destination, destination_port),
        payload: &packet[offset + 8..offset + udp_len],
    })
}

fn add_checksum_bytes(sum: &mut u32, bytes: &[u8]) {
    let mut index = 0;
    while index + 1 < bytes.len() {
        *sum += u32::from(u16::from_be_bytes([bytes[index], bytes[index + 1]]));
        index += 2;
    }
    if index < bytes.len() {
        *sum += u32::from(bytes[index]) << 8;
    }
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;
    for part in parts {
        add_checksum_bytes(&mut sum, part);
    }
    fold_checksum(sum)
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    checksum_parts(&[header])
}

fn build_udp_response(
    client: SocketAddr,
    server: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Option<Vec<u8>> {
    match (client.ip(), server.ip()) {
        (IpAddr::V4(client_ip), IpAddr::V4(server_ip)) => {
            let udp_len = 8_usize.checked_add(payload.len())?;
            let total_len = 20_usize.checked_add(udp_len)?;
            if total_len > mtu || total_len > usize::from(u16::MAX) {
                return None;
            }
            let mut packet = vec![0_u8; total_len];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&server_ip.octets());
            packet[16..20].copy_from_slice(&client_ip.octets());
            let header_checksum = ipv4_header_checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
            packet[20..22].copy_from_slice(&server.port().to_be_bytes());
            packet[22..24].copy_from_slice(&client.port().to_be_bytes());
            packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            packet[28..].copy_from_slice(payload);
            let mut checksum = checksum_parts(&[
                &server_ip.octets(),
                &client_ip.octets(),
                &[0, 17],
                &(udp_len as u16).to_be_bytes(),
                &packet[20..],
            ]);
            if checksum == 0 {
                checksum = 0xffff;
            }
            packet[26..28].copy_from_slice(&checksum.to_be_bytes());
            Some(packet)
        }
        (IpAddr::V6(client_ip), IpAddr::V6(server_ip)) => {
            let udp_len = 8_usize.checked_add(payload.len())?;
            let total_len = 40_usize.checked_add(udp_len)?;
            if total_len > mtu || udp_len > usize::from(u16::MAX) {
                return None;
            }
            let mut packet = vec![0_u8; total_len];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&server_ip.octets());
            packet[24..40].copy_from_slice(&client_ip.octets());
            packet[40..42].copy_from_slice(&server.port().to_be_bytes());
            packet[42..44].copy_from_slice(&client.port().to_be_bytes());
            packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            packet[48..].copy_from_slice(payload);
            let length_field = (udp_len as u32).to_be_bytes();
            let mut checksum = checksum_parts(&[
                &server_ip.octets(),
                &client_ip.octets(),
                &length_field,
                &[0, 0, 0, 17],
                &packet[40..],
            ]);
            if checksum == 0 {
                checksum = 0xffff;
            }
            packet[46..48].copy_from_slice(&checksum.to_be_bytes());
            Some(packet)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::{FlowOutcome, FlowRouteInfo};
    use crate::netstack::{NetstackConfig, run_flow_loop};
    use crate::outbound::OutboundIo;
    use crate::tun::MockTun;
    use std::io;
    use std::sync::Mutex;

    struct TestSender {
        tx: mpsc::Sender<Vec<u8>>,
    }

    impl DatagramSender for TestSender {
        fn send_datagram<'a>(
            &'a mut self,
            payload: &'a [u8],
        ) -> BoxFuture<'a, Result<(), OutboundError>> {
            Box::pin(async move {
                self.tx.send(payload.to_vec()).await.map_err(|_| {
                    OutboundError::Io(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "test UDP sender closed",
                    ))
                })
            })
        }
    }

    struct TestReceiver {
        rx: mpsc::Receiver<Vec<u8>>,
    }

    impl DatagramReceiver for TestReceiver {
        fn recv_datagram<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<u8>, OutboundError>> {
            Box::pin(async move {
                self.rx.recv().await.ok_or_else(|| {
                    OutboundError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "test UDP receiver closed",
                    ))
                })
            })
        }
    }

    struct EchoUdpDialer {
        targets: Arc<Mutex<Vec<Target>>>,
    }

    impl FlowDialer for EchoUdpDialer {
        fn open_datagram_observed(
            &self,
            target: Target,
            flow_id: u64,
            key: &FlowKey,
            observer: &Arc<dyn FlowObserver>,
        ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
            observer.decided(
                flow_id,
                key,
                &FlowRouteInfo {
                    balancer: None,
                    outcome: FlowOutcome::Proxy,
                    outbound: "proxy".to_string(),
                    rule: None,
                    stage: "final".to_string(),
                    domain: None,
                },
            );
            self.open_datagram(target)
        }

        fn dial(
            &self,
            _target: Target,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            Box::pin(async {
                Err(OutboundError::Unsupported(
                    "TCP is not used in this UDP test".to_string(),
                ))
            })
        }

        fn open_datagram(
            &self,
            target: Target,
        ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
            self.targets.lock().expect("targets lock").push(target);
            Box::pin(async move {
                let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(16);
                let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(16);
                tokio::spawn(async move {
                    while let Some(payload) = out_rx.recv().await {
                        if in_tx.send(payload).await.is_err() {
                            break;
                        }
                    }
                });
                Ok((
                    Box::new(TestSender { tx: out_tx }) as Box<dyn DatagramSender>,
                    Box::new(TestReceiver { rx: in_rx }) as Box<dyn DatagramReceiver>,
                ))
            })
        }
    }

    type ClosedRecord = (u64, FlowKey, u64, u64, String);

    #[derive(Default)]
    struct RecordingObserver {
        opened: Mutex<Vec<(u64, FlowKey)>>,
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

    struct TcpOnlyDialer;

    impl FlowDialer for TcpOnlyDialer {
        fn dial(
            &self,
            _target: Target,
        ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
            Box::pin(async {
                Err(OutboundError::Unsupported(
                    "TCP only test dialer".to_string(),
                ))
            })
        }
    }

    fn ipv4_udp_packet(
        source: Ipv4Addr,
        source_port: u16,
        destination: Ipv4Addr,
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut packet = vec![0_u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn ipv6_udp_packet(
        source: Ipv6Addr,
        source_port: u16,
        destination: Ipv6Addr,
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0_u8; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    async fn wait_for_packet(terminator: &mut DatagramTerminator) -> Vec<u8> {
        for _ in 0..200 {
            tokio::task::yield_now().await;
            if let Some(packet) = terminator.poll().into_iter().next() {
                return packet;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("UDP relay did not produce a response");
    }

    #[test]
    fn parses_and_builds_ipv4_and_ipv6_udp_with_checksums() {
        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 53);
        let packet = ipv4_udp_packet(client_ip, 53000, server_ip, 5353, b"query");
        let parsed = parse_udp_packet(&packet).expect("IPv4 UDP");
        assert_eq!(parsed.source, "10.0.0.2:53000".parse().expect("source"));
        assert_eq!(
            parsed.destination,
            "203.0.113.53:5353".parse().expect("destination")
        );
        assert_eq!(parsed.payload, b"query");
        let mut fragment = packet.clone();
        fragment[7] = 1;
        assert!(parse_udp_packet(&fragment).is_none());
        let mut tcp = packet.clone();
        tcp[9] = 6;
        assert!(parse_udp_packet(&tcp).is_none());

        let reply = build_udp_response(
            "10.0.0.2:53000".parse().expect("client"),
            "203.0.113.53:5353".parse().expect("server"),
            b"reply",
            1420,
        )
        .expect("IPv4 response");
        let parsed_reply = parse_udp_packet(&reply).expect("IPv4 reply parses");
        assert_eq!(
            parsed_reply.source,
            "203.0.113.53:5353".parse().expect("reply source")
        );
        assert_eq!(
            parsed_reply.destination,
            "10.0.0.2:53000".parse().expect("reply destination")
        );
        assert_eq!(parsed_reply.payload, b"reply");
        assert_eq!(checksum_parts(&[&reply[..20]]), 0);
        assert_eq!(
            checksum_parts(&[
                &server_ip.octets(),
                &client_ip.octets(),
                &[0, 17],
                &(reply.len() - 20).to_be_bytes(),
                &reply[20..],
            ]),
            0
        );
        assert!(
            build_udp_response(
                "10.0.0.2:53000".parse().expect("client"),
                "203.0.113.53:5353".parse().expect("server"),
                &[0_u8; 600],
                576,
            )
            .is_none()
        );

        let client_v6 = "fd00::2".parse::<Ipv6Addr>().expect("IPv6 client");
        let server_v6 = "2001:db8::53".parse::<Ipv6Addr>().expect("IPv6 server");
        let packet_v6 = ipv6_udp_packet(client_v6, 53000, server_v6, 5353, b"query6");
        let parsed_v6 = parse_udp_packet(&packet_v6).expect("IPv6 UDP");
        assert_eq!(parsed_v6.payload, b"query6");
        let reply_v6 = build_udp_response(
            "[fd00::2]:53000".parse().expect("IPv6 client"),
            "[2001:db8::53]:5353".parse().expect("IPv6 server"),
            b"reply6",
            1420,
        )
        .expect("IPv6 response");
        let parsed_reply_v6 = parse_udp_packet(&reply_v6).expect("IPv6 reply parses");
        assert_eq!(parsed_reply_v6.payload, b"reply6");
        assert_eq!(
            parsed_reply_v6.source,
            "[2001:db8::53]:5353".parse().expect("IPv6 reply source")
        );
        assert_eq!(
            checksum_parts(&[
                &server_v6.octets(),
                &client_v6.octets(),
                &((reply_v6.len() - 40) as u32).to_be_bytes(),
                &[0, 0, 0, 17],
                &reply_v6[40..],
            ]),
            0
        );
    }

    #[tokio::test]
    async fn udp_burst_resumes_in_order_after_the_tunnel_writer_stalls() {
        for upload_first in [true, false] {
            check_stalled_download(upload_first).await;
        }
    }

    async fn check_stalled_download(upload_first: bool) {
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            4,
            Duration::from_secs(30),
        )
        .unwrap()
        .with_upload_first(upload_first);
        let offered = MAX_QUEUED_PACKETS + 16;
        for index in 0..offered {
            relay.ingress_packet(&ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                53000,
                Ipv4Addr::new(203, 0, 113, 1),
                443,
                &(index as u32).to_be_bytes(),
            ));
            tokio::task::yield_now().await;
        }
        let mut replies = relay.poll();
        assert_eq!(replies.len(), MAX_QUEUED_PACKETS);
        for _ in 0..64 {
            tokio::task::yield_now().await;
            replies.extend(relay.poll());
            if replies.len() == offered {
                break;
            }
        }
        assert_eq!(replies.len(), offered);
        for (index, packet) in replies.iter().enumerate() {
            assert_eq!(
                parse_udp_packet(packet).unwrap().payload,
                (index as u32).to_be_bytes()
            );
        }
        relay.shutdown();
        assert!(relay.poll().is_empty());
    }

    #[tokio::test]
    async fn compact_request_reprioritizes_only_its_own_udp_replies() {
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            4,
            Duration::from_secs(30),
        )
        .unwrap();
        let packet = |port| {
            ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                port,
                Ipv4Addr::new(203, 0, 113, 1),
                443,
                &[7; 256],
            )
        };
        relay.ingress_packet(&packet(53000));
        let first = wait_for_packet(&mut relay).await;
        relay.ingress_packet(&packet(53001));
        let second = wait_for_packet(&mut relay).await;
        for flow in relay.flows.values_mut() {
            flow.pace.record(Instant::now(), 3 * 1024 * 1024);
        }
        assert_eq!(
            relay.reply_class(&first, Instant::now()),
            ReplyClass::Download
        );
        relay.ingress_packet(&packet(53000));
        let reply = wait_for_packet(&mut relay).await;
        assert_eq!(
            relay.reply_class(&reply, Instant::now()),
            ReplyClass::Playback
        );
        assert_eq!(
            relay.reply_class(&second, Instant::now()),
            ReplyClass::Download
        );
        let (tx, rx) = tokio::sync::watch::channel(None);
        let (_, flow) = relay
            .flows
            .iter_mut()
            .find(|(k, _)| k.source.port() == 53000)
            .unwrap();
        flow.gaming = Some(rx);
        let hint = Arc::new(AtomicBool::new(true));
        flow.interactive = Some(hint.clone());
        relay.poll();
        assert_eq!(
            relay.reply_class(&first, Instant::now()),
            ReplyClass::Interactive
        );
        hint.store(false, Ordering::Relaxed);
        assert_eq!(
            relay.reply_class(&first, Instant::now()),
            ReplyClass::Interactive
        );
        tx.send_replace(Some(true));
        relay.poll();
        assert_eq!(
            relay.reply_class(&first, Instant::now()),
            ReplyClass::Gaming
        );
        tx.send_replace(Some(false));
        assert_eq!(
            relay.reply_class(&first, Instant::now()),
            ReplyClass::Gaming
        );
        assert_ne!(
            relay.reply_class(&second, Instant::now()),
            ReplyClass::Gaming
        );
        relay.poll();
        assert_ne!(
            relay.reply_class(&first, Instant::now()),
            ReplyClass::Gaming
        );
    }

    #[tokio::test]
    async fn relays_ipv4_and_ipv6_udp_and_reuses_live_flows() {
        let targets = Arc::new(Mutex::new(Vec::new()));
        let mut terminator = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::clone(&targets),
            }),
            1420,
            8,
            Duration::from_secs(30),
        )
        .expect("terminator");
        let packet = ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(203, 0, 113, 53),
            5353,
            b"query",
        );
        terminator.ingress_packet(&packet);
        let reply = wait_for_packet(&mut terminator).await;
        let parsed = parse_udp_packet(&reply).expect("reply");
        assert_eq!(parsed.payload, b"query");
        assert_eq!(parsed.source, "203.0.113.53:5353".parse().expect("source"));
        assert_eq!(targets.lock().expect("targets").len(), 1);
        terminator.ingress_packet(&packet);
        let _ = wait_for_packet(&mut terminator).await;
        assert_eq!(
            targets.lock().expect("targets").len(),
            1,
            "a live five-tuple reuses one association"
        );

        let packet_v6 = ipv6_udp_packet(
            "fd00::2".parse().expect("client"),
            53001,
            "2001:db8::53".parse().expect("server"),
            443,
            b"query6",
        );
        terminator.ingress_packet(&packet_v6);
        let reply_v6 = wait_for_packet(&mut terminator).await;
        let parsed_v6 = parse_udp_packet(&reply_v6).expect("IPv6 reply");
        assert_eq!(parsed_v6.payload, b"query6");
        assert_eq!(targets.lock().expect("targets").len(), 2);
        assert_eq!(terminator.active_flows(), 2);
        terminator.shutdown();
        assert_eq!(terminator.active_flows(), 0);
    }

    #[tokio::test]
    async fn gaming_udp_reserve_and_full_table_do_not_evict_protected_owners() {
        struct Owners;
        impl FlowObserver for Owners {
            fn opened(&self, _: u64, _: &FlowKey) {}
            fn closed(&self, _: u64, _: &FlowKey, _: u64, _: u64, _: &str) {}
            fn admission(
                &self,
                key: &FlowKey,
            ) -> Option<tokio::sync::oneshot::Receiver<Admission>> {
                let (tx, rx) = tokio::sync::oneshot::channel();
                tx.send(match key.source.port() {
                    53001 | 53002 => Admission::Application,
                    53003 => Admission::Game,
                    _ => Admission::Ordinary,
                })
                .unwrap();
                Some(rx)
            }
            fn udp_protection(&self, _: u64, _: Admission) -> Option<Arc<AtomicBool>> {
                Some(Arc::new(AtomicBool::new(true)))
            }
        }
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            1,
            Duration::from_secs(30),
        )
        .unwrap()
        .with_observer(Arc::new(Owners));
        let packet = |port| {
            ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                port,
                Ipv4Addr::new(203, 0, 113, 53),
                5353,
                b"x",
            )
        };
        for port in 53000..=53004 {
            relay.ingress_packet(&packet(port));
            if port == 53003 {
                relay.ingress_packet(&packet(port));
            }
            relay.poll();
        }
        let mut ports: Vec<_> = relay.flows.keys().map(|k| k.source.port()).collect();
        ports.sort_unstable();
        assert_eq!(ports, [53000, 53001, 53003]);
        let game = relay
            .flows
            .iter()
            .find(|(k, _)| k.source.port() == 53003)
            .unwrap()
            .1;
        assert_eq!(game.sender.capacity(), CHANNEL_CAPACITY + GAME_HEADROOM - 1);
        relay.shutdown();
    }

    #[tokio::test]
    async fn gaming_bursts_have_bounded_room_and_survive_ordinary_flow_churn() {
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            2,
            Duration::from_secs(30),
        )
        .unwrap();
        let packet = |port| {
            ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                port,
                Ipv4Addr::new(203, 0, 113, 53),
                5353,
                b"x",
            )
        };
        relay.ingress_packet(&packet(53000));
        relay.flows.values_mut().next().unwrap().game_batch = true;
        relay.ingress_packet(&packet(53001));
        // No await on this single-thread runtime, so the sender cannot drain yet.
        for _ in 0..50 {
            relay.ingress_packet(&packet(53000));
            relay.ingress_packet(&packet(53001));
        }
        for (k, v) in &relay.flows {
            assert_eq!(
                v.sender.capacity(),
                if k.source.port() == 53000 {
                    0
                } else {
                    GAME_HEADROOM
                }
            );
        }
        relay.ingress_packet(&packet(53002));
        assert_eq!(relay.active_flows(), 2);
        assert!(relay.flows.keys().any(|k| k.source.port() == 53000));
        assert!(relay.flows.keys().any(|k| k.source.port() == 53002));
        relay.shutdown();
    }

    #[tokio::test]
    async fn gaming_idle_owner_requires_two_misses_and_discards_stale_results() {
        struct Owner(Mutex<Vec<Option<bool>>>);
        impl FlowObserver for Owner {
            fn opened(&self, _: u64, _: &FlowKey) {}
            fn closed(&self, _: u64, _: &FlowKey, _: u64, _: u64, _: &str) {}
            fn udp_protection(&self, _: u64, _: Admission) -> Option<Arc<AtomicBool>> {
                Some(Arc::new(AtomicBool::new(true)))
            }
            fn udp_owner_present(
                &self,
                _: u64,
            ) -> Option<tokio::sync::oneshot::Receiver<Option<bool>>> {
                let (tx, rx) = tokio::sync::oneshot::channel();
                tx.send(self.0.lock().unwrap().remove(0)).unwrap();
                Some(rx)
            }
        }
        let owner = Arc::new(Owner(Mutex::new(vec![
            Some(true),
            Some(false),
            None,
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        ])));
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            1,
            Duration::from_secs(10),
        )
        .unwrap()
        .with_observer(owner.clone());
        relay.ingress_packet(&ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(203, 0, 113, 53),
            5353,
            b"x",
        ));
        let start = relay.flows.values().next().unwrap().last_seen;
        let at = |s| start + Duration::from_secs(s);
        for s in [11, 41, 44, 74] {
            relay.sweep(at(s));
            relay.sweep(at(s));
            assert_eq!(relay.active_flows(), 1);
        }
        relay.sweep(at(77));
        // A fresh reply invalidates the second negative lookup.
        relay
            .flows
            .values()
            .next()
            .unwrap()
            .bytes_down
            .record(at(77), 32);
        relay.sweep(at(77));
        relay.sweep(at(88));
        relay.sweep(at(88));
        relay.sweep(at(90));
        assert_eq!(relay.active_flows(), 1);
        relay.sweep(at(91));
        relay.sweep(at(91));
        assert_eq!(relay.active_flows(), 0);
        assert!(owner.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn gaming_quiet_socket_survives_idle_and_eviction_but_transport_failure_releases_it() {
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            1,
            Duration::from_secs(10),
        )
        .unwrap();
        let packet = |port| {
            ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                port,
                Ipv4Addr::new(203, 0, 113, 53),
                5353,
                b"x",
            )
        };
        relay.ingress_packet(&packet(53000));
        let flow = relay.flows.values_mut().next().unwrap();
        flow.protected = Some(Arc::new(AtomicBool::new(true)));
        let alive = flow.alive.clone();
        let now = flow.last_seen + Duration::from_secs(3600);
        relay.sweep(now);
        assert_eq!(relay.active_flows(), 1);
        relay.ingress_packet(&packet(53001));
        assert!(relay.flows.keys().any(|k| k.source.port() == 53000));
        alive.store(false, Ordering::SeqCst);
        relay.sweep(now);
        assert_eq!(relay.active_flows(), 0);
    }

    #[tokio::test]
    async fn gaming_receive_only_udp_stays_live_until_both_directions_idle() {
        let idle = Duration::from_secs(10);
        let mut relay = DatagramTerminator::new(
            Arc::new(EchoUdpDialer {
                targets: Arc::default(),
            }),
            1420,
            2,
            idle,
        )
        .unwrap();
        relay.ingress_packet(&ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(203, 0, 113, 53),
            5353,
            b"x",
        ));
        let flow = relay.flows.values().next().unwrap();
        let now = flow.last_seen + idle + Duration::from_secs(1);
        flow.bytes_down.record(now, 256);
        relay.sweep(now);
        assert_eq!(relay.active_flows(), 1);
        relay.sweep(now + idle + Duration::from_secs(1));
        assert_eq!(relay.active_flows(), 0);
    }

    #[tokio::test]
    async fn bounds_flows_and_expires_idle_associations() {
        let targets = Arc::new(Mutex::new(Vec::new()));
        let mut terminator = DatagramTerminator::new(
            Arc::new(EchoUdpDialer { targets }),
            1420,
            2,
            Duration::from_millis(20),
        )
        .expect("terminator");
        for port in 0..4_u16 {
            let packet = ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                53000 + port,
                Ipv4Addr::new(203, 0, 113, 53),
                5353,
                b"x",
            );
            terminator.ingress_packet(&packet);
        }
        assert!(terminator.active_flows() <= 2);
        tokio::time::sleep(Duration::from_millis(35)).await;
        let _ = terminator.poll();
        assert_eq!(terminator.active_flows(), 0);
    }

    #[tokio::test]
    async fn observer_records_udp_open_close_and_bytes() {
        let observer = Arc::new(RecordingObserver::default());
        let targets = Arc::new(Mutex::new(Vec::new()));
        let mut terminator = DatagramTerminator::new(
            Arc::new(EchoUdpDialer { targets }),
            1420,
            4,
            Duration::from_secs(30),
        )
        .expect("terminator")
        .with_observer(Arc::clone(&observer) as Arc<dyn FlowObserver>);
        let packet = ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(203, 0, 113, 53),
            5353,
            b"query",
        );
        terminator.ingress_packet(&packet);
        let _ = wait_for_packet(&mut terminator).await;
        let opened = observer.opened.lock().expect("opened");
        assert_eq!(opened.len(), 1);
        let span_id = opened[0].0;
        assert!(span_id & (1_u64 << 63) != 0, "UDP span id sets high bit");
        assert_eq!(
            opened[0].1.destination,
            "203.0.113.53:5353".parse().expect("destination")
        );
        drop(opened);
        terminator.shutdown();
        let closed = observer.closed.lock().expect("closed");
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].0, span_id);
        assert_eq!(closed[0].2, 5);
        assert_eq!(closed[0].3, 5);
        assert_eq!(closed[0].4, "shutdown");
        let decided = observer.decided.lock().expect("decided");
        assert_eq!(decided.len(), 1);
        assert_eq!(decided[0].0, span_id);
        assert_eq!(decided[0].2.outcome, FlowOutcome::Proxy);
        assert_eq!(decided[0].2.stage, "final");
        drop(decided);
        let metered = observer.metered.lock().expect("metered");
        let metered_up: u64 = metered
            .iter()
            .filter(|entry| entry.0 == span_id)
            .map(|entry| entry.2)
            .sum();
        let metered_down: u64 = metered
            .iter()
            .filter(|entry| entry.0 == span_id)
            .map(|entry| entry.3)
            .sum();
        assert_eq!(metered_up, 5, "UDP upload delta arrives before close");
        assert_eq!(metered_down, 5, "UDP download delta arrives before close");
    }

    #[tokio::test]
    async fn unsupported_datagram_dialer_drops_udp_and_releases_flow() {
        let mut terminator =
            DatagramTerminator::new(Arc::new(TcpOnlyDialer), 1420, 4, Duration::from_secs(30))
                .expect("terminator");
        let packet = ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(203, 0, 113, 53),
            5353,
            b"drop",
        );
        terminator.ingress_packet(&packet);
        for _ in 0..100 {
            tokio::task::yield_now().await;
            let packets = terminator.poll();
            assert!(packets.is_empty(), "unsupported UDP must not emit replies");
            if terminator.active_flows() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(terminator.active_flows(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn run_flow_loop_relays_udp_before_the_next_tick() {
        let targets = Arc::new(Mutex::new(Vec::new()));
        let (tun, mut handle) = MockTun::pair("tun0", 1420);
        let loop_task = tokio::spawn(run_flow_loop(
            tun,
            Arc::new(EchoUdpDialer { targets }),
            NetstackConfig::default(),
        ));
        let packet = ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(203, 0, 113, 53),
            5353,
            b"ping",
        );
        let started = tokio::time::Instant::now();
        handle.inbound.send(packet).await.expect("inject UDP");
        let reply = tokio::time::timeout(Duration::from_secs(2), handle.outbound.recv())
            .await
            .expect("timeout")
            .expect("reply");
        let parsed = parse_udp_packet(&reply).expect("reply packet");
        assert_eq!(parsed.payload, b"ping");
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "reply waited for a timer"
        );
        drop(handle.inbound);
        let result = tokio::time::timeout(Duration::from_secs(2), loop_task)
            .await
            .expect("loop exit timeout")
            .expect("loop join");
        assert!(result.is_ok());
    }
}
