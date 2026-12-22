//! Userspace UDP datagram relay for the client TUN (ADR-0018).
//!
//! Each five-tuple maps to one bounded outbound datagram association. Ingress IPv4/IPv6 UDP
//! packets are parsed without fragmentation support, their payload is sent through the
//! association, and replies are rebuilt as checksummed IP/UDP packets for the client. Flow
//! creation, queued replies and channels are bounded; idle or failed flows are removed and
//! aborted. Payload bytes and credentials are never logged.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ordonnanz_core::{Host, Target};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::flows::{FlowKey, Transport};
use crate::netstack::{FlowDialer, FlowObserver};
use crate::outbound::OutboundError;
use crate::tun::BoxFuture;

const CHANNEL_CAPACITY: usize = 32;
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

struct UdpFlowEntry {
    span_id: u64,
    sender: mpsc::Sender<Vec<u8>>,
    alive: Arc<AtomicBool>,
    last_seen: Instant,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

/// Bounded per-five-tuple UDP relay over a [`FlowDialer`].
pub struct DatagramTerminator {
    dialer: Arc<dyn FlowDialer>,
    mtu: usize,
    max_flows: usize,
    idle: Duration,
    flows: HashMap<FlowKey, UdpFlowEntry>,
    output: Arc<Mutex<VecDeque<Vec<u8>>>>,
    observer: Option<Arc<dyn FlowObserver>>,
    next_id: u64,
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
        Ok(Self {
            dialer,
            mtu,
            max_flows,
            idle,
            flows: HashMap::new(),
            output: Arc::new(Mutex::new(VecDeque::new())),
            observer: None,
            next_id: 0,
        })
    }

    /// Attach a lifecycle observer for tracing; UDP span ids set the high bit.
    pub fn with_observer(mut self, observer: Arc<dyn FlowObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Number of live UDP flow entries.
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Feed one raw IP packet; non-UDP or malformed packets are ignored.
    pub fn ingress_packet(&mut self, packet: &[u8]) {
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
                entry.last_seen = now;
                if let Err(mpsc::error::TrySendError::Closed(_)) =
                    entry.sender.try_send(parsed.payload.to_vec())
                {
                    entry.alive.store(false, Ordering::SeqCst);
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
        while self.flows.len() >= self.max_flows {
            if !self.evict_oldest() {
                break;
            }
        }
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let alive = Arc::new(AtomicBool::new(true));
        let target = Target::new(
            host_from_ip(parsed.destination.ip()),
            parsed.destination.port(),
        );
        let span_id = (1_u64 << 63) | self.next_id;
        self.next_id = self.next_id.wrapping_add(1) & ((1_u64 << 63) - 1);
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let task = handle.spawn(run_udp_flow(
            Arc::clone(&self.dialer),
            target,
            parsed.source,
            parsed.destination,
            parsed.payload.to_vec(),
            receiver,
            Arc::clone(&self.output),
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
                span_id,
                sender,
                alive,
                last_seen: now,
                bytes_up,
                bytes_down,
                task,
            },
        );
        if let Some(observer) = &self.observer {
            observer.opened(span_id, &key);
        }
    }

    /// Drain queued reply packets and expire idle or failed flows.
    pub fn poll(&mut self) -> Vec<Vec<u8>> {
        self.sweep(Instant::now());
        let mut packets = Vec::new();
        if let Ok(mut queue) = self.output.lock() {
            while let Some(packet) = queue.pop_front() {
                packets.push(packet);
            }
        }
        packets
    }

    /// Abort every flow task and discard queued replies.
    pub fn shutdown(&mut self) {
        let flows: Vec<(FlowKey, UdpFlowEntry)> = self.flows.drain().collect();
        for (key, entry) in flows {
            self.report_closed(&key, &entry, "shutdown");
            entry.alive.store(false, Ordering::SeqCst);
            entry.task.abort();
        }
        if let Ok(mut queue) = self.output.lock() {
            queue.clear();
        }
    }

    fn report_closed(&self, key: &FlowKey, entry: &UdpFlowEntry, reason: &str) {
        if let Some(observer) = &self.observer {
            observer.closed(
                entry.span_id,
                key,
                entry.bytes_up.load(Ordering::Relaxed),
                entry.bytes_down.load(Ordering::Relaxed),
                reason,
            );
        }
    }

    fn sweep(&mut self, now: Instant) {
        let idle = self.idle;
        let mut closed = Vec::new();
        self.flows.retain(|key, entry| {
            let alive = entry.alive.load(Ordering::SeqCst);
            let fresh = now.saturating_duration_since(entry.last_seen) <= idle;
            if !alive || !fresh {
                entry.alive.store(false, Ordering::SeqCst);
                entry.task.abort();
                closed.push((
                    key.clone(),
                    entry.span_id,
                    entry.bytes_up.load(Ordering::Relaxed),
                    entry.bytes_down.load(Ordering::Relaxed),
                    if alive { "idle" } else { "error" },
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
            .min_by_key(|(_, entry)| entry.last_seen)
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
    mut queue: mpsc::Receiver<Vec<u8>>,
    output: Arc<Mutex<VecDeque<Vec<u8>>>>,
    mtu: usize,
    alive: Arc<AtomicBool>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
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
    bytes_up.fetch_add(first_delta, Ordering::Relaxed);
    if let Some(observer) = &observer {
        observer.metered(span_id, &key, first_delta, 0);
    }
    let upload = async {
        while let Some(payload) = queue.recv().await {
            if sender.send_datagram(&payload).await.is_err() {
                break;
            }
            let delta = payload.len() as u64;
            bytes_up.fetch_add(delta, Ordering::Relaxed);
            if let Some(observer) = &observer {
                observer.metered(span_id, &key, delta, 0);
            }
        }
    };
    let download = async {
        loop {
            let Ok(payload) = receiver.recv_datagram().await else {
                break;
            };
            let delta = payload.len() as u64;
            bytes_down.fetch_add(delta, Ordering::Relaxed);
            if let Some(observer) = &observer {
                observer.metered(span_id, &key, 0, delta);
            }
            if let Some(packet) = build_udp_response(source, destination, &payload, mtu) {
                if let Ok(mut queue) = output.lock() {
                    if queue.len() < MAX_QUEUED_PACKETS {
                        queue.push_back(packet);
                    }
                }
            }
        }
    };
    tokio::select! {
        _ = upload => {}
        _ = download => {}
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

    #[tokio::test]
    async fn run_flow_loop_relays_udp_over_mock_tun() {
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
        handle.inbound.send(packet).await.expect("inject UDP");
        let reply = tokio::time::timeout(Duration::from_secs(2), handle.outbound.recv())
            .await
            .expect("timeout")
            .expect("reply");
        let parsed = parse_udp_packet(&reply).expect("reply packet");
        assert_eq!(parsed.payload, b"ping");
        drop(handle.inbound);
        let result = tokio::time::timeout(Duration::from_secs(2), loop_task)
            .await
            .expect("loop exit timeout")
            .expect("loop join");
        assert!(result.is_ok());
    }
}
