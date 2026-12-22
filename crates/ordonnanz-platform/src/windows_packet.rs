//! Bounded packet channel and daemon-side [`TunDevice`] for the Windows Wintun helper.
//!
//! Invariants: packet frames carry one whole IP packet behind an eight-byte versioned header
//! (magic `OP`, protocol version, zero flags, big-endian payload length) and never exceed
//! [`MAX_HELPER_PACKET_BYTES`]; the device never truncates a packet and rejects writes above
//! its MTU before they reach the privileged helper. The helper owns the adapter and streams
//! packets over an owner-ACL named pipe; ring-full sends remain lossy inside the helper
//! instead of backpressuring the flow loop. Malformed, wrong-version and oversized frames
//! are rejected before allocation. Terminal errors must reach the flow loop even if the
//! receive queue is full or the helper stops accepting writes while inbound traffic is idle.

use std::io::{self, Read, Write};
#[cfg(target_os = "windows")]
use std::sync::Arc;
#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicBool, Ordering};

use ordonnanz_client_core::tun::{BoxFuture, TunDevice};
use tokio::sync::mpsc;

/// Magic prefix of every helper packet-channel frame.
pub const PACKET_FRAME_MAGIC: [u8; 2] = *b"OP";
/// Version of the helper packet-channel frame header.
pub const PACKET_FRAME_VERSION: u8 = 1;
/// Size of the versioned helper packet-channel frame header in bytes.
pub const PACKET_FRAME_HEADER_BYTES: usize = 8;
/// Largest IP packet the packet channel accepts (the 16-bit IP total length limit).
pub const MAX_HELPER_PACKET_BYTES: usize = 65_535;
/// Minimum IP MTU accepted by a helper TUN device.
pub const MIN_HELPER_MTU: usize = 576;
/// Maximum IP MTU accepted by a helper TUN device.
pub const MAX_HELPER_MTU: usize = 65_535;
/// Result of reading one packet from the helper packet channel.
pub type PacketRead = io::Result<Option<Vec<u8>>>;

/// Write one bounded packet frame to a helper packet stream.
///
/// # Errors
///
/// Returns an invalid-input error for a packet above [`MAX_HELPER_PACKET_BYTES`] or an I/O
/// error when the stream cannot be written.
pub fn write_packet_frame<W: Write>(writer: &mut W, packet: &[u8]) -> io::Result<()> {
    if packet.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper packet frame must not be empty",
        ));
    }
    if packet.len() > MAX_HELPER_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "helper packet of {} bytes exceeds the {} byte limit",
                packet.len(),
                MAX_HELPER_PACKET_BYTES
            ),
        ));
    }
    let mut header = [0_u8; PACKET_FRAME_HEADER_BYTES];
    header[..2].copy_from_slice(&PACKET_FRAME_MAGIC);
    header[2] = PACKET_FRAME_VERSION;
    header[3] = 0;
    header[4..].copy_from_slice(&(packet.len() as u32).to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(packet)?;
    writer.flush()
}

fn parse_packet_header(header: &[u8; PACKET_FRAME_HEADER_BYTES]) -> io::Result<usize> {
    if header[..2] != PACKET_FRAME_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper packet frame has an invalid magic prefix",
        ));
    }
    if header[2] != PACKET_FRAME_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "helper packet frame version {} is not supported (expected {})",
                header[2], PACKET_FRAME_VERSION
            ),
        ));
    }
    if header[3] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper packet frame uses unsupported flags",
        ));
    }
    let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if length == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper packet frame is empty",
        ));
    }
    if length > MAX_HELPER_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "helper packet frame of {length} bytes exceeds the {MAX_HELPER_PACKET_BYTES} byte limit"
            ),
        ));
    }
    Ok(length)
}

/// Read one bounded packet frame, rejecting oversized declarations before allocating the body.
///
/// Returns `Ok(None)` when the peer closes cleanly before the next header byte.
///
/// # Errors
///
/// Returns an I/O error for a truncated frame, an empty or oversized declaration or a read
/// failure.
pub fn read_packet_frame<R: Read>(reader: &mut R) -> PacketRead {
    let mut header = [0_u8; PACKET_FRAME_HEADER_BYTES];
    let mut filled = 0;
    while filled < header.len() {
        let read = reader.read(&mut header[filled..])?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper packet pipe closed mid-frame header",
            ));
        }
        filled += read;
    }
    let length = parse_packet_header(&header)?;
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Read a full packet frame, interrupting between frames when `stop` is set.
///
/// Only used for the Windows helper packet pipe where a peer can stay connected while the
/// session is torn down; the data pipe remains byte-streamed and frames stay bounded.
///
/// # Errors
///
/// Returns an I/O error for a malformed frame or a failed pipe read.
#[cfg(target_os = "windows")]
pub fn read_packet_frame_interruptible(
    reader: &mut std::fs::File,
    stop: &AtomicBool,
) -> PacketRead {
    use std::os::windows::io::AsRawHandle as _;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED, HANDLE,
    };
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    enum Wait {
        Ready,
        Closed,
        Stopped,
    }
    fn wait_available(file: &std::fs::File, needed: u32, stop: &AtomicBool) -> io::Result<Wait> {
        loop {
            if stop.load(Ordering::SeqCst) {
                return Ok(Wait::Stopped);
            }
            let mut available = 0_u32;
            // SAFETY: the file handle is live and null buffers ask only for the byte count.
            let ok = unsafe {
                PeekNamedPipe(
                    file.as_raw_handle() as HANDLE,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(code)
                        if code == ERROR_BROKEN_PIPE
                            || code == ERROR_NO_DATA
                            || code == ERROR_PIPE_NOT_CONNECTED
                ) {
                    return Ok(Wait::Closed);
                }
                return Err(error);
            }
            if available >= needed {
                return Ok(Wait::Ready);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let mut header = [0_u8; PACKET_FRAME_HEADER_BYTES];
    match wait_available(reader, PACKET_FRAME_HEADER_BYTES as u32, stop)? {
        Wait::Ready => {}
        Wait::Closed | Wait::Stopped => return Ok(None),
    }
    reader.read_exact(&mut header)?;
    let length = parse_packet_header(&header)?;
    let needed = u32::try_from(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "helper packet frame length is out of range",
        )
    })?;
    match wait_available(reader, needed, stop)? {
        Wait::Ready => {}
        Wait::Closed | Wait::Stopped => return Ok(None),
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// A packet channel frame reader used by [`HelperTunDevice`].
pub trait PacketFrameReader: Send {
    /// Read the next bounded packet frame, or `None` on clean closure.
    fn read_frame(&mut self) -> PacketRead;
}

/// A packet channel frame writer used by [`HelperTunDevice`].
pub trait PacketFrameWriter: Send {
    /// Write one bounded packet frame.
    fn write_frame(&mut self, packet: &[u8]) -> io::Result<()>;
}

impl PacketFrameReader for std::fs::File {
    fn read_frame(&mut self) -> PacketRead {
        read_packet_frame(self)
    }
}

impl PacketFrameWriter for std::fs::File {
    fn write_frame(&mut self, packet: &[u8]) -> io::Result<()> {
        write_packet_frame(self, packet)
    }
}

enum InboundEvent {
    Packet(Vec<u8>),
    Error(io::Error),
}

/// Daemon-side [`TunDevice`] that moves whole IP packets over the helper packet channel.
pub struct HelperTunDevice {
    name: String,
    mtu: usize,
    incoming: mpsc::Receiver<InboundEvent>,
    outgoing: mpsc::Sender<Vec<u8>>,
}

impl HelperTunDevice {
    /// Build a device from independent packet-frame reader and writer halves.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for an empty name or out-of-range MTU, or a thread
    /// spawn failure.
    pub fn from_parts(
        mut reader: Box<dyn PacketFrameReader>,
        mut writer: Box<dyn PacketFrameWriter>,
        name: impl Into<String>,
        mtu: usize,
    ) -> io::Result<Self> {
        let name = name.into();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "helper TUN name is empty, too long or contains a control character",
            ));
        }
        if !(MIN_HELPER_MTU..=MAX_HELPER_MTU).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "helper TUN MTU is outside the supported IP range",
            ));
        }
        let (incoming_tx, incoming_rx) = mpsc::channel::<InboundEvent>(256);
        let (outgoing_tx, mut outgoing_rx) = mpsc::channel::<Vec<u8>>(256);
        std::thread::Builder::new()
            .name("ordonnanz-helper-tun-rx".to_string())
            .spawn(move || {
                loop {
                    match reader.read_frame() {
                        Ok(Some(packet)) => {
                            if packet.is_empty() {
                                continue;
                            }
                            match incoming_tx.try_send(InboundEvent::Packet(packet)) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => continue,
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            // This dedicated thread can wait for room or receiver shutdown.
                            let _ = incoming_tx.blocking_send(InboundEvent::Error(error));
                            break;
                        }
                    }
                }
            })?;
        std::thread::Builder::new()
            .name("ordonnanz-helper-tun-tx".to_string())
            .spawn(move || {
                while let Some(packet) = outgoing_rx.blocking_recv() {
                    if writer.write_frame(&packet).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            name,
            mtu,
            incoming: incoming_rx,
            outgoing: outgoing_tx,
        })
    }

    /// Connect to the helper packet pipes and build the daemon-side TUN device.
    ///
    /// `down_pipe` carries helper-to-daemon packets and `up_pipe` carries daemon-to-helper
    /// packets. Separate pipes close cleanly in both directions on teardown.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when a local pipe is unavailable or the device threads cannot be
    /// started.
    #[cfg(target_os = "windows")]
    pub fn connect(
        down_pipe: &str,
        up_pipe: &str,
        name: impl Into<String>,
        mtu: usize,
    ) -> io::Result<Self> {
        let reader = crate::windows_helper::connect_helper_packet_pipe(down_pipe)?;
        let writer = crate::windows_helper::connect_helper_packet_pipe(up_pipe)?;
        Self::from_parts(Box::new(reader), Box::new(writer), name, mtu)
    }
}

impl TunDevice for HelperTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let event = tokio::select! {
                biased;
                _ = self.outgoing.closed() => return Err(writer_closed()),
                event = self.incoming.recv() => event,
            };
            match event {
                None => Ok(0),
                Some(InboundEvent::Packet(packet)) => {
                    if packet.len() > self.mtu {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "helper packet of {} bytes exceeds the helper TUN MTU of {}",
                                packet.len(),
                                self.mtu
                            ),
                        ));
                    }
                    if packet.len() > buffer.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "helper packet of {} bytes does not fit a {}-byte buffer",
                                packet.len(),
                                buffer.len()
                            ),
                        ));
                    }
                    let length = packet.len();
                    buffer[..length].copy_from_slice(&packet);
                    Ok(length)
                }
                Some(InboundEvent::Error(error)) => Err(error),
            }
        })
    }

    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if packet.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to send an empty packet to the helper",
                ));
            }
            if packet.len() > self.mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "packet of {} bytes exceeds the helper TUN MTU of {}",
                        packet.len(),
                        self.mtu
                    ),
                ));
            }
            match self.outgoing.try_send(packet.to_vec()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(writer_closed()),
            }
        })
    }
}

fn writer_closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "helper packet writer closed")
}

/// One live Wintun backend exposed to the Windows helper packet pump.
#[cfg(target_os = "windows")]
#[derive(Clone)]
pub struct HelperPacketSession {
    backend: crate::windows::WindowsWintunBackend,
    mtu: usize,
    stop: Arc<AtomicBool>,
}

#[cfg(target_os = "windows")]
impl HelperPacketSession {
    /// Wrap a started Windows Wintun backend for packet-channel pumping.
    #[must_use]
    pub fn new(backend: crate::windows::WindowsWintunBackend, mtu: usize) -> Self {
        Self {
            backend,
            mtu,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signal the pump to stop and close the Wintun session so blocked receives wake up.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.backend.end_session();
    }

    /// Pump Wintun-bound packets from the helper adapter to the daemon `down` pipe.
    ///
    /// Returns a protocol error for a failed or oversized write; a clean pipe close or a
    /// session stop ends the pump without error and closes the Wintun session.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for a write failure or Wintun receive error before teardown.
    pub fn pump_down(&self, connection: &mut std::fs::File) -> io::Result<()> {
        let stop = Arc::clone(&self.stop);
        let mut failure = None;
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            match self.backend.receive_packet_interruptible(&stop) {
                Ok(Some(packet)) => {
                    if packet.is_empty() {
                        continue;
                    }
                    if let Err(error) = write_packet_frame(connection, &packet) {
                        if !stop.load(Ordering::SeqCst) {
                            failure = Some(error);
                        }
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    if !stop.load(Ordering::SeqCst) {
                        failure = Some(error);
                    }
                    break;
                }
            }
        }
        self.stop.store(true, Ordering::SeqCst);
        self.backend.end_session();
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Pump daemon-bound packets from the helper `up` pipe into the Wintun adapter.
    ///
    /// Returns a protocol error for malformed or oversized frames; a clean pipe close or a
    /// session stop ends the pump without error and closes the Wintun session.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for malformed frames or packet send failures before teardown.
    pub fn pump_up(&self, connection: &mut std::fs::File) -> io::Result<()> {
        let mut failure = None;
        loop {
            match read_packet_frame_interruptible(connection, &self.stop) {
                Ok(Some(packet)) => {
                    if packet.len() > self.mtu {
                        failure = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "helper packet frame of {} bytes exceeds the MTU of {}",
                                packet.len(),
                                self.mtu
                            ),
                        ));
                        break;
                    }
                    if let Err(error) = self.backend.send_packet(&packet) {
                        if !self.stop.load(Ordering::SeqCst) {
                            failure = Some(error);
                        }
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    if !self.stop.load(Ordering::SeqCst) {
                        failure = Some(error);
                    }
                    break;
                }
            }
        }
        self.stop.store(true, Ordering::SeqCst);
        self.backend.end_session();
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    struct FakeReader {
        frames: Mutex<Vec<PacketRead>>,
    }

    impl PacketFrameReader for FakeReader {
        fn read_frame(&mut self) -> PacketRead {
            let mut frames = self.frames.lock().expect("frames lock");
            if frames.is_empty() {
                Ok(None)
            } else {
                frames.remove(0)
            }
        }
    }

    struct FakeWriter {
        written: Arc<Mutex<Vec<Vec<u8>>>>,
        fail: bool,
    }

    impl PacketFrameWriter for FakeWriter {
        fn write_frame(&mut self, packet: &[u8]) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "writer closed"));
            }
            self.written
                .lock()
                .expect("written lock")
                .push(packet.to_vec());
            Ok(())
        }
    }

    fn frame_header(version: u8, flags: u8, length: u32) -> Vec<u8> {
        let mut header = Vec::with_capacity(PACKET_FRAME_HEADER_BYTES);
        header.extend_from_slice(&PACKET_FRAME_MAGIC);
        header.push(version);
        header.push(flags);
        header.extend_from_slice(&length.to_be_bytes());
        header
    }

    #[test]
    fn packet_frames_round_trip_and_reject_bad_headers() {
        let mut bytes = Vec::new();
        write_packet_frame(&mut bytes, b"ip-packet").expect("writes frame");
        assert_eq!(bytes.len(), PACKET_FRAME_HEADER_BYTES + 9);
        assert_eq!(&bytes[..2], &PACKET_FRAME_MAGIC);
        assert_eq!(bytes[2], PACKET_FRAME_VERSION);
        assert_eq!(bytes[3], 0);
        assert_eq!(&bytes[4..8], &9_u32.to_be_bytes());
        let mut cursor = Cursor::new(bytes);
        assert_eq!(
            read_packet_frame(&mut cursor).expect("reads"),
            Some(b"ip-packet".to_vec())
        );
        assert_eq!(read_packet_frame(&mut cursor).expect("eof"), None);

        assert!(write_packet_frame(&mut Vec::new(), &[]).is_err());
        assert!(
            write_packet_frame(&mut Vec::new(), &vec![0_u8; MAX_HELPER_PACKET_BYTES + 1]).is_err()
        );
        let empty = Cursor::new(frame_header(PACKET_FRAME_VERSION, 0, 0));
        assert_eq!(
            read_packet_frame(&mut Cursor::new(empty.into_inner()))
                .expect_err("empty rejected")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let oversized = Cursor::new(frame_header(
            PACKET_FRAME_VERSION,
            0,
            MAX_HELPER_PACKET_BYTES as u32 + 1,
        ));
        assert_eq!(
            read_packet_frame(&mut Cursor::new(oversized.into_inner()))
                .expect_err("oversized rejected")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut bad_magic = frame_header(PACKET_FRAME_VERSION, 0, 1);
        bad_magic[0] = b'X';
        assert!(
            read_packet_frame(&mut Cursor::new(bad_magic))
                .expect_err("bad magic rejected")
                .to_string()
                .contains("magic")
        );
        let wrong_version = frame_header(PACKET_FRAME_VERSION + 1, 0, 1);
        assert!(
            read_packet_frame(&mut Cursor::new(wrong_version))
                .expect_err("wrong version rejected")
                .to_string()
                .contains("version")
        );
        let bad_flags = frame_header(PACKET_FRAME_VERSION, 1, 1);
        assert!(
            read_packet_frame(&mut Cursor::new(bad_flags))
                .expect_err("flags rejected")
                .to_string()
                .contains("flags")
        );
        let mut truncated = frame_header(PACKET_FRAME_VERSION, 0, 4);
        truncated.extend_from_slice(&[1, 2]);
        assert_eq!(
            read_packet_frame(&mut Cursor::new(truncated))
                .expect_err("truncated rejected")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            read_packet_frame(&mut Cursor::new(&[b'O', b'P', 1][..]))
                .expect_err("truncated header rejected")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn full_windows_packet_queue_preserves_terminal_read_error() {
        struct BurstReader {
            remaining: usize,
            full: Option<tokio::sync::oneshot::Sender<()>>,
        }
        impl PacketFrameReader for BurstReader {
            fn read_frame(&mut self) -> PacketRead {
                if self.remaining == 0 {
                    self.full.take().unwrap().send(()).unwrap();
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
                self.remaining -= 1;
                Ok(Some(vec![42]))
            }
        }
        let (full, ready) = tokio::sync::oneshot::channel();
        let reader = BurstReader {
            remaining: 256,
            full: Some(full),
        };
        let writer = FakeWriter {
            written: Arc::default(),
            fail: false,
        };
        let mut device =
            HelperTunDevice::from_parts(Box::new(reader), Box::new(writer), "ordnzt0", 1420)
                .unwrap();
        ready.await.unwrap();
        let mut buffer = [0];
        for _ in 0..256 {
            assert_eq!(device.read_packet(&mut buffer).await.unwrap(), 1);
        }
        assert_eq!(
            device.read_packet(&mut buffer).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(device.read_packet(&mut buffer).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn failed_writer_interrupts_an_idle_windows_packet_read() {
        struct IdleReader(std::sync::mpsc::Receiver<()>);
        impl PacketFrameReader for IdleReader {
            fn read_frame(&mut self) -> PacketRead {
                let _ = self.0.recv();
                Ok(None)
            }
        }

        let (_hold_open, idle) = std::sync::mpsc::channel();
        let writer = FakeWriter {
            written: Arc::default(),
            fail: true,
        };
        let mut device = HelperTunDevice::from_parts(
            Box::new(IdleReader(idle)),
            Box::new(writer),
            "ordnzt0",
            1420,
        )
        .expect("device");
        device.write_packet(b"outbound").await.expect("queued");
        let mut buffer = [0; 1420];
        let error = tokio::time::timeout(Duration::from_secs(2), device.read_packet(&mut buffer))
            .await
            .expect("writer failure must wake the read without another packet")
            .expect_err("helper writer stopped");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            device.write_packet(b"next").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn helper_tun_moves_packets_both_directions_and_enforces_mtu() {
        let incoming = FakeReader {
            frames: Mutex::new(vec![
                Ok(Some(b"inbound".to_vec())),
                Err(io::Error::new(io::ErrorKind::InvalidData, "bad frame")),
            ]),
        };
        let written = Arc::new(Mutex::new(Vec::new()));
        let writer = FakeWriter {
            written: Arc::clone(&written),
            fail: false,
        };
        let mut device =
            HelperTunDevice::from_parts(Box::new(incoming), Box::new(writer), "ordnzt0", 1420)
                .expect("device");
        assert_eq!(device.name(), "ordnzt0");
        assert_eq!(device.mtu(), 1420);

        let mut buffer = [0_u8; 1500];
        assert_eq!(device.read_packet(&mut buffer).await.expect("reads"), 7);
        assert_eq!(&buffer[..7], b"inbound");
        assert_eq!(
            device
                .read_packet(&mut buffer)
                .await
                .expect_err("error propagates")
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(device.read_packet(&mut buffer).await.expect("closed"), 0);

        device.write_packet(b"outbound").await.expect("writes");
        assert!(
            device
                .write_packet(&vec![0_u8; 1421])
                .await
                .expect_err("oversized")
                .kind()
                == io::ErrorKind::InvalidInput
        );
        assert!(device.write_packet(&[]).await.is_err());
        for _ in 0..100 {
            if !written.lock().expect("written lock").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            written.lock().expect("written lock").as_slice(),
            &[b"outbound".to_vec()]
        );
    }

    #[test]
    fn helper_tun_rejects_invalid_configuration_and_oversized_inbound_packets() {
        let written = Arc::new(Mutex::new(Vec::new()));
        assert!(
            HelperTunDevice::from_parts(
                Box::new(FakeReader {
                    frames: Mutex::new(Vec::new()),
                }),
                Box::new(FakeWriter {
                    written: Arc::clone(&written),
                    fail: false,
                }),
                "",
                1420,
            )
            .is_err()
        );
        assert!(
            HelperTunDevice::from_parts(
                Box::new(FakeReader {
                    frames: Mutex::new(Vec::new()),
                }),
                Box::new(FakeWriter {
                    written: Arc::clone(&written),
                    fail: false,
                }),
                "ordnzt0",
                100,
            )
            .is_err()
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let incoming = FakeReader {
            frames: Mutex::new(vec![Ok(Some(vec![0_u8; 1500]))]),
        };
        let writer = FakeWriter {
            written,
            fail: true,
        };
        let mut device =
            HelperTunDevice::from_parts(Box::new(incoming), Box::new(writer), "ordnzt0", 1420)
                .expect("device");
        runtime.block_on(async {
            let mut small = [0_u8; 64];
            assert_eq!(
                device
                    .read_packet(&mut small)
                    .await
                    .expect_err("oversized inbound packet")
                    .kind(),
                io::ErrorKind::InvalidData
            );
        });
        // Dropping the device removes the writer sender; the writer thread exits on its own.
        drop(device);
    }
}
