//! The TUN seam: what the engine needs from a layer-3 device, and a mock for tests.
//!
//! Invariants: the engine never sees a platform type. A device reports its name and MTU,
//! moves whole IP packets, and cannot silently truncate one: a packet larger than the buffer
//! is an error, not a short read.

use std::future::Future;
use std::io;
use std::pin::Pin;

use tokio::sync::mpsc;

/// A boxed future, used because the trait must stay object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A layer-3 device the engine reads from and writes to.
///
/// Implementations live in `ordonnanz-platform`: Linux TUN, a macOS `utun` fd handed over by
/// the system extension, Wintun, or an Android `VpnService` descriptor.
pub trait TunDevice: Send {
    /// Interface name, used in logs and in the route table.
    fn name(&self) -> &str;

    /// Largest packet the device carries, in bytes.
    fn mtu(&self) -> usize;

    /// Read one IP packet. A zero-length read means the device closed.
    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;

    /// Write one IP packet.
    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;
}

/// The test side of a [`MockTun`].
pub struct MockTunHandle {
    /// Inject packets as if they arrived from the tunnel.
    pub inbound: mpsc::Sender<Vec<u8>>,
    /// Observe packets the engine wrote.
    pub outbound: mpsc::Receiver<Vec<u8>>,
    /// Device name for assertions.
    pub name: String,
    /// Device MTU for assertions.
    pub mtu: usize,
}

/// An in-memory device: useful for engine tests on any operating system.
pub struct MockTun {
    name: String,
    mtu: usize,
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<Vec<u8>>,
}

impl MockTun {
    /// Build a device and the handle a test drives it with.
    pub fn pair(name: impl Into<String>, mtu: usize) -> (Self, MockTunHandle) {
        let (inbound_tx, inbound_rx) = mpsc::channel(64);
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        let name = name.into();

        (
            Self {
                name: name.clone(),
                mtu,
                inbound: inbound_rx,
                outbound: outbound_tx,
            },
            MockTunHandle {
                inbound: inbound_tx,
                outbound: outbound_rx,
                name,
                mtu,
            },
        )
    }
}

impl TunDevice for MockTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let Some(packet) = self.inbound.recv().await else {
                return Ok(0);
            };
            if packet.len() > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "packet of {} bytes does not fit a buffer of {} bytes",
                        packet.len(),
                        buffer.len()
                    ),
                ));
            }
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        })
    }

    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if packet.len() > self.mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "packet of {} bytes exceeds the MTU of {}",
                        packet.len(),
                        self.mtu
                    ),
                ));
            }
            self.outbound
                .send(packet.to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "device closed"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packets_travel_in_both_directions() {
        let (mut device, handle) = MockTun::pair("tun0", 1500);
        assert_eq!(device.name(), "tun0");
        assert_eq!(device.mtu(), 1500);

        handle
            .inbound
            .send(b"inbound".to_vec())
            .await
            .expect("injects");

        let mut buffer = [0_u8; 1500];
        let read = device.read_packet(&mut buffer).await.expect("reads");
        assert_eq!(&buffer[..read], b"inbound");

        device.write_packet(b"outbound").await.expect("writes");
        let mut outbound = handle.outbound;
        assert_eq!(
            outbound.recv().await.expect("observes"),
            b"outbound".to_vec()
        );
    }

    #[tokio::test]
    async fn an_oversized_packet_is_an_error_not_a_short_read() {
        let (mut device, handle) = MockTun::pair("tun0", 1500);
        handle
            .inbound
            .send(vec![0_u8; 2000])
            .await
            .expect("injects");

        let mut buffer = [0_u8; 1500];
        let error = device
            .read_packet(&mut buffer)
            .await
            .expect_err("must not truncate");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let error = device
            .write_packet(&vec![0_u8; 2000])
            .await
            .expect_err("must not send over the MTU");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn a_closed_device_reads_zero() {
        let (mut device, handle) = MockTun::pair("tun0", 1500);
        drop(handle);
        let mut buffer = [0_u8; 64];
        assert_eq!(device.read_packet(&mut buffer).await.expect("reads"), 0);
    }
}
