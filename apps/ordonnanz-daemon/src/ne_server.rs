//! macOS Network Extension provider IPC server and packet data plane.
//!
//! The extension sends a Start frame (optional profile name). The daemon activates the
//! profile, resolves and pins the outbound server, replies with Ack carrying the server IP
//! for the provider's excluded route, then exchanges framed 4096-byte-bounded IP packets.
//! TCP packets enter the userspace TCP terminator (`run_flow_loop`) with the active VLESS
//! outbound; IPv4 UDP port 53 queries are resolved through the active DNS pipeline and
//! VLESS UDP upstream. Stop or disconnect tears the session down. Socket permissions are
//! 0600 and packet bytes are never logged.

use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(target_os = "macos")]
use crate::ne_xpc::{XpcConnection, XpcReceive};
use anyhow::{Context as _, Result, bail};
use ordonnanz_client_core::domain_cache::DomainCache;
use ordonnanz_client_core::handoff::FlowHandoff;
use ordonnanz_client_core::netstack::{
    NetstackConfig, NetstackError, ProfileDialer, run_flow_loop_with_observer,
};
use ordonnanz_client_core::tun::{BoxFuture, TunDevice};
#[cfg(any(target_os = "macos", test))]
use ordonnanz_platform::ne_ipc::decode_frame;
use ordonnanz_platform::ne_ipc::{
    Frame, HEADER_LEN, IPC_VERSION, MAX_PAYLOAD, MessageKind, decode_header, encode_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{Semaphore, mpsc};

use crate::control::{ControlBackend, NeDnsReply, NeSessionSpec};

const MAX_DNS_IN_FLIGHT: usize = 32;

/// Bind the extension IPC socket, secure it and serve one active tunnel session at a time.
///
/// # Errors
///
/// Returns an error when the socket path cannot be created/secured, an existing non-socket
/// path would be replaced, or another server owns the socket.
pub fn spawn(socket_path: PathBuf, backend: Arc<ControlBackend>) -> Result<()> {
    let listener = bind_ipc_listener(&socket_path)?;
    eprintln!(
        "ordonnanzd: Network Extension IPC socket {}",
        socket_path.display()
    );
    let active = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else {
                continue;
            };
            let backend = Arc::clone(&backend);
            let active = Arc::clone(&active);
            let Some(mut slot) = SessionSlot::acquire(&active) else {
                let mut stream = stream;
                if let Ok(frame) = encode_frame(MessageKind::Error, 0, b"tunnel already connected")
                {
                    let _ = write_sync_frame(&mut stream, &frame);
                }
                continue;
            };
            std::thread::spawn(move || {
                // Keep the accepted socket alive through runtime teardown. Otherwise a
                // rejected Start can reach EOF while the session slot is still occupied.
                let result = stream
                    .try_clone()
                    .map_err(|error| format!("cannot duplicate NE IPC socket: {error}"))
                    .and_then(|session| handle_connection(session, backend, &mut slot));
                slot.release();
                drop(stream);
                if let Err(error) = result {
                    eprintln!(
                        "ordonnanzd: Network Extension IPC session: {}",
                        ordonnanz_observe::redaction::redact(&error)
                    );
                }
            });
        }
    });
    Ok(())
}

fn write_sync_frame(stream: &mut UnixStream, frame: &[u8]) -> io::Result<()> {
    use std::io::Write as _;

    stream.write_all(frame)?;
    stream.flush()
}

/// Owns the single active Network Extension session slot.
struct SessionSlot {
    active: Arc<AtomicBool>,
    held: bool,
}

impl SessionSlot {
    fn acquire(active: &Arc<AtomicBool>) -> Option<Self> {
        active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self {
                active: Arc::clone(active),
                held: true,
            })
    }

    fn release(&mut self) {
        if self.held {
            self.held = false;
            self.active.store(false, Ordering::SeqCst);
        }
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.release();
    }
}

fn bind_ipc_listener(socket_path: &Path) -> Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
    }
    match std::fs::symlink_metadata(socket_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                bail!(
                    "refusing to replace non-socket path {}",
                    socket_path.display()
                );
            }
            if UnixStream::connect(socket_path).is_ok() {
                bail!(
                    "another Network Extension IPC server is already listening on {}",
                    socket_path.display()
                );
            }
            std::fs::remove_file(socket_path)
                .with_context(|| format!("cannot remove stale {}", socket_path.display()))?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", socket_path.display()));
        }
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("cannot bind {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot secure {}", socket_path.display()))?;
    Ok(listener)
}

fn handle_connection(
    stream: UnixStream,
    backend: Arc<ControlBackend>,
    slot: &mut SessionSlot,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start NE IPC runtime: {error}"))?;
    runtime.block_on(serve_connection(stream, backend, slot))
}

async fn serve_connection(
    stream: UnixStream,
    backend: Arc<ControlBackend>,
    slot: &mut SessionSlot,
) -> Result<(), String> {
    stream
        .set_nonblocking(true)
        .map_err(|error| format!("cannot configure NE IPC socket: {error}"))?;
    let mut stream = tokio::net::UnixStream::from_std(stream)
        .map_err(|error| format!("cannot register NE IPC socket: {error}"))?;

    let first = tokio::time::timeout(Duration::from_secs(30), read_frame_async(&mut stream))
        .await
        .map_err(|_| "timed out waiting for Network Extension Start frame".to_string())?
        .map_err(|error| format!("cannot read Start frame: {error}"))?;
    let Some(frame) = first else {
        return Ok(());
    };
    if frame.kind != MessageKind::Start {
        // Release before the terminal response so an immediate reconnect cannot race the
        // handler thread's cleanup and receive a stale "tunnel already connected".
        slot.release();
        let _ = write_frame_async(
            &mut stream,
            MessageKind::Error,
            0,
            b"expected Start frame before packets",
        )
        .await;
        return Ok(());
    }
    let profile_hint = match std::str::from_utf8(&frame.payload) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                slot.release();
                let _ = write_frame_async(
                    &mut stream,
                    MessageKind::Error,
                    0,
                    b"profile name is invalid",
                )
                .await;
                return Ok(());
            }
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Err(_) => {
            slot.release();
            let _ = write_frame_async(
                &mut stream,
                MessageKind::Error,
                0,
                b"profile name is not UTF-8",
            )
            .await;
            return Ok(());
        }
    };
    let prepare_backend = Arc::clone(&backend);
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_backend.prepare_ne_session(profile_hint.as_deref())
    })
    .await
    .map_err(|error| format!("cannot prepare Network Extension session: {error}"))?;
    let spec = match prepared {
        Ok(spec) => spec,
        Err(error) => {
            slot.release();
            let message = ordonnanz_observe::redaction::redact(&error.message);
            let _ = write_frame_async(&mut stream, MessageKind::Error, 0, message.as_bytes()).await;
            return Ok(());
        }
    };
    if let Err(error) =
        write_frame_async(&mut stream, MessageKind::Ack, 1, spec.server_ip.as_bytes()).await
    {
        end_session(backend).await;
        return Err(format!("cannot send Start acknowledgement: {error}"));
    }

    let (read_half, write_half) = stream.into_split();
    let (frame_tx, frame_rx) = mpsc::channel::<Frame>(64);
    let reader = tokio::spawn(async move {
        let mut read_half = read_half;
        while let Ok(Some(frame)) = read_frame_async(&mut read_half).await {
            if frame_tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    let result = run_session(backend, spec, frame_rx, FrameWriter::Unix(write_half)).await;
    reader.abort();
    result
}

enum FrameWriter {
    Unix(OwnedWriteHalf),
    #[cfg(target_os = "macos")]
    Xpc(Arc<crate::ne_xpc::XpcConnection>),
}

impl FrameWriter {
    async fn send_frame(
        &mut self,
        kind: MessageKind,
        sequence: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        let frame = encode_frame(kind, sequence, payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        match self {
            Self::Unix(write_half) => {
                write_half.write_all(&frame).await?;
                write_half.flush().await
            }
            #[cfg(target_os = "macos")]
            Self::Xpc(connection) => connection
                .send(&frame)
                .map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error)),
        }
    }
}

async fn run_session(
    backend: Arc<ControlBackend>,
    spec: NeSessionSpec,
    incoming: mpsc::Receiver<Frame>,
    writer: FrameWriter,
) -> Result<(), String> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    backend.register_ne_shutdown(shutdown_tx);
    let (output, output_rx) = mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::spawn(write_packets(writer, output_rx));
    let mtu = spec.netstack.mtu.clamp(576, MAX_PAYLOAD);
    let domains = Arc::new(DomainCache::default());
    let device = NeTunDevice {
        domains: Arc::clone(&domains),
        incoming,
        output,
        mtu,
        shutdown: shutdown_rx,
        dns_backend: Some(Arc::clone(&backend)),
        dns_slots: Arc::new(Semaphore::new(MAX_DNS_IN_FLIGHT)),
    };
    let observer = backend.flow_observer();
    let result = run_flow_loop_with_observer(
        device,
        Arc::new(FlowHandoff::new(Arc::new(
            ProfileDialer::new(spec.outbound).with_domains(domains),
        ))),
        NetstackConfig {
            mtu,
            ..spec.netstack
        },
        observer,
    )
    .await;
    let _ = writer.await;
    backend.clear_ne_shutdown();
    end_session(backend).await;
    match result {
        Ok(()) => Ok(()),
        Err(NetstackError::Io(error))
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

async fn end_session(backend: Arc<ControlBackend>) {
    let _ = tokio::task::spawn_blocking(move || backend.end_ne_session()).await;
}

async fn write_packets(
    mut writer: FrameWriter,
    mut output: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let mut sequence = 2_u32;
    while let Some(packet) = output.recv().await {
        writer
            .send_frame(MessageKind::Packet, sequence, &packet)
            .await?;
        sequence = sequence.saturating_add(1);
    }
    Ok(())
}

async fn read_frame_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut header = [0_u8; HEADER_LEN];
    let first = reader.read(&mut header[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let (kind, sequence, length) = decode_header(&header)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(Some(Frame {
        version: IPC_VERSION,
        kind,
        sequence,
        payload,
    }))
}

async fn write_frame_async(
    stream: &mut tokio::net::UnixStream,
    kind: MessageKind,
    sequence: u32,
    payload: &[u8],
) -> io::Result<()> {
    let frame = encode_frame(kind, sequence, payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    stream.write_all(&frame).await?;
    stream.flush().await
}

#[derive(Debug, Clone, Copy)]
struct UdpQueryPacket {
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
}

fn parse_ipv4_udp_dns_query(packet: &[u8]) -> Option<(UdpQueryPacket, &[u8])> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 17 {
        return None;
    }
    let flags_fragments = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_fragments & 0x3fff != 0 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let end = if total_len == 0 {
        packet.len()
    } else {
        total_len.min(packet.len())
    };
    if end < ihl + 8 {
        return None;
    }
    let udp = &packet[ihl..end];
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    if destination_port != 53 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || ihl + udp_len > end {
        return None;
    }
    let payload = &packet[ihl + 8..ihl + udp_len];
    if payload.is_empty() {
        return None;
    }
    Some((
        UdpQueryPacket {
            source: [packet[12], packet[13], packet[14], packet[15]],
            destination: [packet[16], packet[17], packet[18], packet[19]],
            source_port,
        },
        payload,
    ))
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp_response(query: &UdpQueryPacket, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut packet = vec![0_u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&query.destination);
    packet[16..20].copy_from_slice(&query.source);
    let checksum = ipv4_header_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&53_u16.to_be_bytes());
    packet[22..24].copy_from_slice(&query.source_port.to_be_bytes());
    packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}

// Do not learn from failed, oversized or undeliverable replies. Register before
// publishing the packet so the first connection can use the hint.
async fn deliver_dns(
    reply: NeDnsReply,
    query: &UdpQueryPacket,
    output: &mpsc::Sender<Vec<u8>>,
    domains: &DomainCache,
) {
    if reply.response.len().saturating_add(28) > MAX_PAYLOAD {
        return;
    }
    let Ok(slot) = output.reserve().await else {
        return;
    };
    let packet = build_ipv4_udp_response(query, &reply.response);
    if let Some((name, answer)) = reply.observation {
        domains.record_resolution(&name, &answer);
    }
    slot.send(packet);
}

struct NeTunDevice {
    domains: Arc<DomainCache>,
    incoming: mpsc::Receiver<Frame>,
    output: mpsc::Sender<Vec<u8>>,
    mtu: usize,
    shutdown: tokio::sync::watch::Receiver<bool>,
    dns_backend: Option<Arc<ControlBackend>>,
    dns_slots: Arc<Semaphore>,
}

impl TunDevice for NeTunDevice {
    fn name(&self) -> &str {
        "network-extension"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            loop {
                let next = {
                    let mut shutdown = self.shutdown.clone();
                    if *shutdown.borrow() {
                        return Ok(0);
                    }
                    tokio::select! {
                        frame = self.incoming.recv() => frame,
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return Ok(0);
                            }
                            continue;
                        }
                    }
                };
                match next {
                    Some(frame) => match frame.kind {
                        MessageKind::Packet => {
                            if frame.payload.is_empty() {
                                continue;
                            }
                            if let Some(dns_backend) = self.dns_backend.as_ref() {
                                if let Some((query_packet, dns_query)) =
                                    parse_ipv4_udp_dns_query(&frame.payload)
                                {
                                    if let Ok(permit) =
                                        Arc::clone(&self.dns_slots).try_acquire_owned()
                                    {
                                        let backend = Arc::clone(dns_backend);
                                        let domains = Arc::clone(&self.domains);
                                        let output = self.output.clone();
                                        let dns_query = dns_query.to_vec();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            let resolved = tokio::task::spawn_blocking(move || {
                                                backend.resolve_ne_dns(&dns_query)
                                            })
                                            .await;
                                            if let Ok(Some(response)) = resolved {
                                                deliver_dns(
                                                    response,
                                                    &query_packet,
                                                    &output,
                                                    &domains,
                                                )
                                                .await;
                                            }
                                        });
                                    }
                                    continue;
                                }
                            }
                            if frame.payload.len() > buffer.len() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!(
                                        "extension packet of {} bytes exceeds buffer of {} bytes",
                                        frame.payload.len(),
                                        buffer.len()
                                    ),
                                ));
                            }
                            let length = frame.payload.len();
                            buffer[..length].copy_from_slice(&frame.payload);
                            return Ok(length);
                        }
                        MessageKind::Stop | MessageKind::Error => return Ok(0),
                        MessageKind::Start | MessageKind::Status | MessageKind::Ack => continue,
                    },
                    None => return Ok(0),
                }
            }
        })
    }

    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if packet.len() > self.mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "outbound packet of {} bytes exceeds MTU {}",
                        packet.len(),
                        self.mtu
                    ),
                ));
            }
            self.output.send(packet.to_vec()).await.map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "extension IPC writer closed")
            })
        })
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn attach_xpc(service: String, backend: Arc<ControlBackend>) -> Result<(), String> {
    let connection = Arc::new(XpcConnection::open(&service)?);
    let mut buffer = vec![0_u8; HEADER_LEN + MAX_PAYLOAD];
    let start_frame = match connection.receive(&mut buffer, 10_000) {
        XpcReceive::Frame(length) => {
            let (frame, consumed) = decode_frame(&buffer[..length])
                .map_err(|error| format!("invalid Network Extension Start frame: {error}"))?;
            if consumed != length {
                return Err(
                    "Network Extension Start message did not contain exactly one frame".to_string(),
                );
            }
            frame
        }
        XpcReceive::Timeout => {
            return Err(
                "timed out waiting for the Network Extension provider to start".to_string(),
            );
        }
        XpcReceive::Closed => {
            return Err("Network Extension closed the XPC connection before Start".to_string());
        }
        XpcReceive::Error(error) => {
            return Err(format!(
                "cannot receive Network Extension Start frame: {error}"
            ));
        }
    };
    if start_frame.kind != MessageKind::Start {
        return Err("expected a Start frame from the Network Extension provider".to_string());
    }
    let profile_hint = match std::str::from_utf8(&start_frame.payload) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                let message = "profile name is invalid";
                let _ = connection.send(
                    &encode_frame(MessageKind::Error, 0, message.as_bytes())
                        .map_err(|error| error.to_string())?,
                );
                return Err(message.to_string());
            }
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Err(_) => {
            let message = "profile name is not UTF-8";
            let _ = connection.send(
                &encode_frame(MessageKind::Error, 0, message.as_bytes())
                    .map_err(|error| error.to_string())?,
            );
            return Err(message.to_string());
        }
    };
    let spec = match backend.prepare_ne_session(profile_hint.as_deref()) {
        Ok(spec) => spec,
        Err(error) => {
            let message = ordonnanz_observe::redaction::redact(&error.message);
            if let Ok(error_frame) = encode_frame(MessageKind::Error, 0, message.as_bytes()) {
                let _ = connection.send(&error_frame);
            }
            return Err(message);
        }
    };
    let ack = encode_frame(MessageKind::Ack, 1, spec.server_ip.as_bytes())
        .map_err(|error| format!("cannot encode Start acknowledgement: {error}"))?;
    if let Err(error) = connection.send(&ack) {
        backend.end_ne_session();
        return Err(format!("cannot send Start acknowledgement: {error}"));
    }
    let (frame_tx, frame_rx) = mpsc::channel::<Frame>(64);
    let stop = Arc::new(AtomicBool::new(false));
    let reader_connection = Arc::clone(&connection);
    let reader_stop = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("ordonnanz-ne-xpc-reader".to_string())
        .spawn(move || {
            let mut buffer = vec![0_u8; HEADER_LEN + MAX_PAYLOAD];
            while !reader_stop.load(Ordering::SeqCst) {
                match reader_connection.receive(&mut buffer, 200) {
                    XpcReceive::Frame(length) => match decode_frame(&buffer[..length]) {
                        Ok((frame, consumed)) if consumed == length => {
                            if frame_tx.blocking_send(frame).is_err() {
                                break;
                            }
                        }
                        _ => break,
                    },
                    XpcReceive::Timeout => continue,
                    XpcReceive::Closed | XpcReceive::Error(_) => break,
                }
            }
        })
        .map_err(|error| format!("cannot start Network Extension XPC reader: {error}"))?;
    let session_connection = Arc::clone(&connection);
    let session_stop = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("ordonnanz-ne-xpc-session".to_string())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                session_stop.store(true, Ordering::SeqCst);
                return;
            };
            runtime.block_on(async move {
                let result = run_session(
                    backend,
                    spec,
                    frame_rx,
                    FrameWriter::Xpc(session_connection),
                )
                .await;
                session_stop.store(true, Ordering::SeqCst);
                if let Err(error) = result {
                    eprintln!(
                        "ordonnanzd: Network Extension XPC session: {}",
                        ordonnanz_observe::redaction::redact(&error)
                    );
                }
            });
        })
        .map_err(|error| {
            stop.store(true, Ordering::SeqCst);
            format!("cannot start Network Extension XPC session: {error}")
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn vless_observed_tcp_flow_becomes_proxy_in_ledger_instead_of_pending() {
        use crate::traces::FlowLedger;
        use ordonnanz_client_core::netstack::FlowDialer;
        use ordonnanz_client_core::{FlowKey, Transport};
        use ordonnanz_core::{Host, Target};
        use ordonnanz_observe::FlowDecision;

        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();
        let key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40000".parse().expect("client"),
            "203.0.113.10:443".parse().expect("destination"),
        );
        observer.opened(1, &key);
        let pending = ledger.connections(1);
        assert_eq!(pending.summary.active.pending, 1);

        let domains = Arc::new(DomainCache::default());
        let dialer = ProfileDialer::new(ordonnanz_client_core::VlessOutboundConfig {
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
        let dialer = FlowHandoff::new(Arc::new(dialer.with_domains(domains.clone())));
        domains.record("video.example", &[key.destination.ip()]);
        assert_eq!(
            dialer.cached_domain(key.destination.ip()).as_deref(),
            Some("video.example")
        );
        let _dial = dialer.dial_observed(
            Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 10)), 443),
            1,
            &key,
            &observer,
        );

        let decided = ledger.connections(1);
        assert_eq!(decided.total, 1);
        assert_eq!(decided.connections[0].decision, FlowDecision::Proxy);
        assert_eq!(decided.connections[0].outbound, "vless");
        assert_eq!(decided.summary.active.pending, 0);
        assert_eq!(decided.summary.active.proxy, 1);
    }

    #[test]
    fn socket_path_is_not_replaced_when_it_is_a_regular_file() {
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-ne-path-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("ne.sock");
        std::fs::write(&path, b"user-file").expect("fixture file");
        let error = bind_ipc_listener(&path).expect_err("regular file must be refused");
        assert!(error.to_string().contains("non-socket"));
        assert_eq!(std::fs::read(&path).expect("file kept"), b"user-file");
        std::fs::remove_file(&path).expect("remove fixture");
        let listener = bind_ipc_listener(&path).expect("bind socket");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
        let _replacement = bind_ipc_listener(&path).expect("stale socket replaced");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn native_dns_hints_follow_delivered_answers_and_stay_in_one_session() {
        let domains = DomainCache::default();
        let query = UdpQueryPacket {
            source: [10, 0, 0, 2],
            destination: [10, 0, 0, 1],
            source_port: 53000,
        };
        let (output, mut packets) = mpsc::channel(1);
        let ips = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let answer = |ip| ordonnanz_dns::Resolution {
            answers: vec![ip],
            source: ordonnanz_dns::AnswerSource::Upstream,
            server: None,
        };
        for (i, ip) in ips.into_iter().enumerate() {
            let mut wire =
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05video\x07example\x00"
                    .to_vec();
            wire.extend_from_slice(&[0, if i == 0 { 1 } else { 28 }, 0, 1]);
            let response =
                ordonnanz_client_core::dns_server::encode_response(&wire, wire.len(), &[ip], 60, 0);
            let reply = NeDnsReply {
                response: response.clone(),
                observation: Some(("video.example".into(), answer(ip))),
            };
            deliver_dns(reply, &query, &output, &domains).await;
            assert_eq!(&packets.recv().await.unwrap()[28..], &response);
            assert_eq!(
                domains.scheduling_hint(ip).as_deref(),
                Some("video.example")
            );
            assert_eq!(DomainCache::default().scheduling_hint(ip), None);
        }
        let other = "192.0.2.2".parse().unwrap();
        let make_reply = |size| NeDnsReply {
            response: vec![0; size],
            observation: Some(("download.example".into(), answer(other))),
        };
        deliver_dns(make_reply(MAX_PAYLOAD), &query, &output, &domains).await;
        assert!(packets.try_recv().is_err());
        drop(packets);
        deliver_dns(make_reply(12), &query, &output, &domains).await;
        assert_eq!(domains.scheduling_hint(other), None);
    }

    #[test]
    fn dns_udp_packets_are_classified_and_answered_with_swapped_endpoints() {
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&Ipv4Addr::new(10, 0, 0, 2).octets());
        packet.extend_from_slice(&Ipv4Addr::new(10, 0, 0, 1).octets());
        packet.extend_from_slice(&53000_u16.to_be_bytes());
        packet.extend_from_slice(&53_u16.to_be_bytes());
        packet.extend_from_slice(&20_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        let (query, dns) = parse_ipv4_udp_dns_query(&packet).expect("DNS query");
        assert_eq!(dns.len(), 12);
        let response = build_ipv4_udp_response(&query, &[0xaa, 0xbb, 0xcc]);
        assert_eq!(response[0], 0x45);
        assert_eq!(response[9], 17);
        assert_eq!(&response[12..16], &Ipv4Addr::new(10, 0, 0, 1).octets());
        assert_eq!(&response[16..20], &Ipv4Addr::new(10, 0, 0, 2).octets());
        assert_eq!(u16::from_be_bytes([response[20], response[21]]), 53);
        assert_eq!(u16::from_be_bytes([response[22], response[23]]), 53000);
        assert_eq!(ipv4_header_checksum(&response[..20]), 0);
        assert_eq!(&response[28..], &[0xaa, 0xbb, 0xcc]);
        assert!(parse_ipv4_udp_dns_query(&response).is_none());
    }

    #[test]
    fn shutdown_watch_stops_packet_read_without_a_frame() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (_frame_tx, frame_rx) = mpsc::channel(4);
            let (output, _output_rx) = mpsc::channel(4);
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut device = NeTunDevice {
                domains: Arc::new(DomainCache::default()),
                incoming: frame_rx,
                output,
                mtu: 1420,
                shutdown: shutdown_rx,
                dns_backend: None,
                dns_slots: Arc::new(Semaphore::new(1)),
            };
            let signal = tokio::spawn(async move {
                shutdown_tx.send(true).expect("signal");
            });
            let mut buffer = [0_u8; 1420];
            let read =
                tokio::time::timeout(Duration::from_secs(2), device.read_packet(&mut buffer))
                    .await
                    .expect("timeout")
                    .expect("read");
            assert_eq!(read, 0);
            signal.await.expect("signal task");
        });
    }

    #[test]
    fn device_exchanges_packets_over_a_socket_pair_and_stops_cleanly() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (server, mut client) = tokio::net::UnixStream::pair().expect("pair");
            let (_read_half, write_half) = server.into_split();
            let (frame_tx, frame_rx) = mpsc::channel(16);
            let (output, output_rx) = mpsc::channel(16);
            let writer = tokio::spawn(write_packets(FrameWriter::Unix(write_half), output_rx));
            let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut device = NeTunDevice {
                domains: Arc::new(DomainCache::default()),
                incoming: frame_rx,
                output,
                mtu: 1420,
                shutdown: shutdown_rx,
                dns_backend: None,
                dns_slots: Arc::new(Semaphore::new(4)),
            };
            let inbound = encode_frame(MessageKind::Packet, 1, &[0x45; 40]).expect("frame");
            let (frame, _) = decode_frame(&inbound).expect("decode");
            frame_tx.send(frame).await.expect("write");
            let mut buffer = [0_u8; 1420];
            let read = device.read_packet(&mut buffer).await.expect("read");
            assert_eq!(read, 40);
            assert_eq!(buffer[0], 0x45);
            device.write_packet(&[0x60; 48]).await.expect("write reply");
            let header = read_frame_async(&mut client)
                .await
                .expect("read header")
                .expect("frame");
            assert_eq!(header.kind, MessageKind::Packet);
            assert_eq!(header.sequence, 2);
            assert_eq!(header.payload, vec![0x60; 48]);

            let oversized = encode_frame(MessageKind::Packet, 2, &[0u8; 1421]).expect("frame");
            let (frame, _) = decode_frame(&oversized).expect("decode oversized");
            frame_tx.send(frame).await.expect("write oversized");
            let error = device
                .read_packet(&mut buffer)
                .await
                .expect_err("oversized packet must fail");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

            let stop = encode_frame(MessageKind::Stop, 3, &[]).expect("stop");
            let (frame, _) = decode_frame(&stop).expect("decode stop");
            frame_tx.send(frame).await.expect("write stop");
            assert_eq!(device.read_packet(&mut buffer).await.expect("stop"), 0);

            let too_big = vec![0u8; 1421];
            assert!(
                device.write_packet(&too_big).await.expect_err("mtu").kind()
                    == io::ErrorKind::InvalidInput
            );
            drop(device);
            let _ = writer.await;
        });
    }
}
