//! Linux TUN device creation and packet I/O.
//!
//! A TUN device is a file descriptor created by `ioctl(TUNSETIFF)` on `/dev/net/tun` with
//! `IFF_TUN | IFF_NO_PI`, so reads return bare IP packets with no prefix header. The device
//! exists only while the descriptor is open; dropping it removes the interface.
//!
//! Invariants: packets are moved whole, the interface is brought up with the requested MTU
//! before `create` returns, and every `unsafe` block states the kernel contract it relies on.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ordonnanz_client_core::tun::{BoxFuture, TunDevice};
use tokio::io::unix::AsyncFd;

const TUN_DEVICE: &str = "/dev/net/tun";
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_UP: libc::c_short = 0x0001;
const IFF_RUNNING: libc::c_short = 0x0040;
const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
const SIOCSIFMTU: libc::c_ulong = 0x8922;
const IFNAME_SIZE: usize = 16;

/// `struct ifreq` is 40 bytes: the name, the flags and a union we only ever zero.
#[repr(C)]
struct IfReq {
    name: [u8; IFNAME_SIZE],
    flags: libc::c_short,
    reserved: [u8; 22],
}

impl IfReq {
    fn with_name(name: &str) -> io::Result<Self> {
        let bytes = name.as_bytes();
        if bytes.len() >= IFNAME_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface name is too long",
            ));
        }
        let mut request = Self {
            name: [0; IFNAME_SIZE],
            flags: 0,
            reserved: [0; 22],
        };
        request.name[..bytes.len()].copy_from_slice(bytes);
        Ok(request)
    }

    fn name(&self) -> String {
        let length = self
            .name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.name.len());
        String::from_utf8_lossy(&self.name[..length]).to_string()
    }
}

/// A Linux TUN device.
pub struct LinuxTun {
    descriptor: Option<OwnedFd>,
    async_fd: Option<AsyncFd<OwnedFd>>,
    name: String,
    mtu: usize,
}

impl LinuxTun {
    /// Wrap a descriptor received from the helper.
    ///
    /// The helper created the interface; the descriptor is a duplicate of its TUN fd, so
    /// this process can read and write packets without any further privilege.
    pub fn from_fd(descriptor: std::os::fd::OwnedFd, name: String, mtu: u16) -> Self {
        let _ = set_nonblocking(&descriptor);
        Self {
            descriptor: Some(descriptor),
            async_fd: None,
            name,
            mtu: usize::from(mtu),
        }
    }

    /// The descriptor to hand to the core.
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        if let Some(descriptor) = &self.descriptor {
            return descriptor.as_raw_fd();
        }
        self.async_fd
            .as_ref()
            .map(|async_fd| async_fd.get_ref().as_raw_fd())
            .unwrap_or(-1)
    }

    async fn asynchronous(&mut self) -> io::Result<&mut AsyncFd<OwnedFd>> {
        if self.async_fd.is_none() {
            let descriptor = self
                .descriptor
                .take()
                .ok_or_else(|| io::Error::other("TUN descriptor is unavailable"))?;
            set_nonblocking(&descriptor)?;
            // SAFETY: `descriptor` is an owned open file descriptor that remains owned by
            // the `AsyncFd` for its whole lifetime and is never replaced.
            let async_fd = unsafe { AsyncFd::register(descriptor) }.map_err(io::Error::from)?;
            self.async_fd = Some(async_fd);
        }
        self.async_fd
            .as_mut()
            .ok_or_else(|| io::Error::other("TUN descriptor is unavailable"))
    }

    /// Create the device, bring it up and set its MTU.
    ///
    /// # Errors
    ///
    /// Returns the kernel error when `/dev/net/tun` cannot be opened (not root, no
    /// capability, or the module is missing), the name is in use, or the interface cannot be
    /// brought up.
    pub fn create(requested_name: &str, mtu: u16) -> io::Result<Self> {
        let name = requested_name.to_string();
        let path = std::ffi::CString::new(TUN_DEVICE)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "device path has a nul"))?;
        // SAFETY: `path` is a valid nul-terminated string and `open` has no other
        // preconditions; the returned descriptor is checked below and wrapped immediately.
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh descriptor owned by nobody else.
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut request = IfReq::with_name(&name)?;
        request.flags = IFF_TUN | IFF_NO_PI;
        // SAFETY: `request` is a correctly sized `ifreq` for TUNSETIFF, and the descriptor
        // is open on `/dev/net/tun`.
        let result = unsafe { libc::ioctl(descriptor.as_raw_fd(), TUNSETIFF as _, &mut request) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        let actual_name = request.name();

        let control = SocketGuard::new()?;
        control.set_mtu(&actual_name, mtu)?;
        control.bring_up(&actual_name)?;

        set_nonblocking(&descriptor)?;
        Ok(Self {
            descriptor: Some(descriptor),
            async_fd: None,
            name: actual_name,
            mtu: usize::from(mtu),
        })
    }
}

impl TunDevice for LinuxTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let async_fd = self.asynchronous().await?;
            loop {
                let mut ready = async_fd.readable().await?;
                let result = ready.try_io(|inner| {
                    let descriptor = inner.get_ref().as_raw_fd();
                    // SAFETY: the descriptor is open and the buffer is valid for its length.
                    let read =
                        unsafe { libc::read(descriptor, buffer.as_mut_ptr().cast(), buffer.len()) };
                    if read < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(read as usize)
                });
                match result {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        })
    }

    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let async_fd = self.asynchronous().await?;
            let mut offset = 0_usize;
            while offset < packet.len() {
                let mut ready = async_fd.writable().await?;
                let result = ready.try_io(|inner| {
                    let descriptor = inner.get_ref().as_raw_fd();
                    // SAFETY: the descriptor is open and the remaining buffer is valid.
                    let written = unsafe {
                        libc::write(
                            descriptor,
                            packet[offset..].as_ptr().cast(),
                            packet.len() - offset,
                        )
                    };
                    if written < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(written as usize)
                });
                match result {
                    Ok(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TUN accepted no bytes",
                        ));
                    }
                    Ok(Ok(written)) => offset += written,
                    Ok(Err(error)) => return Err(error),
                    Err(_would_block) => continue,
                }
            }
            Ok(())
        })
    }
}

fn set_nonblocking(descriptor: &OwnedFd) -> io::Result<()> {
    let descriptor = descriptor.as_raw_fd();
    // SAFETY: fcntl operates on a valid open descriptor.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFL takes an int flags value for the same open descriptor.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A datagram socket used only for `SIOC*` interface ioctls.
struct SocketGuard {
    raw: RawSocket,
}

struct RawSocket(libc::c_int);

impl RawSocket {
    fn as_raw_fd(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned by this guard and closed exactly once.
        unsafe {
            libc::close(self.0);
        }
    }
}

impl SocketGuard {
    fn new() -> io::Result<Self> {
        // SAFETY: `socket` has no preconditions beyond valid constants.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            raw: RawSocket(raw),
        })
    }

    fn set_mtu(&self, name: &str, mtu: u16) -> io::Result<()> {
        let mut request = IfReq::with_name(name)?;
        // `ifr_mtu` shares storage with the flags/union area; the first four bytes of the
        // union hold the integer on little-endian Linux.
        let bytes = i32::from(mtu).to_ne_bytes();
        request.flags = i16::from_ne_bytes([bytes[0], bytes[1]]);
        request.reserved[..2].copy_from_slice(&bytes[2..4]);

        // SAFETY: `request` is a valid `ifreq` whose union area carries an `int` MTU.
        let result = unsafe {
            libc::ioctl(
                self.raw.as_raw_fd(),
                SIOCSIFMTU as _,
                &request as *const IfReq,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn bring_up(&self, name: &str) -> io::Result<()> {
        let mut request = IfReq::with_name(name)?;
        // SAFETY: `request` is a valid `ifreq` for SIOCGIFFLAGS.
        let result = unsafe {
            libc::ioctl(
                self.raw.as_raw_fd(),
                SIOCGIFFLAGS as _,
                &mut request as *mut IfReq,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        request.flags |= IFF_UP | IFF_RUNNING;
        // SAFETY: `request` now carries the flags returned by SIOCGIFFLAGS plus IFF_UP.
        let result = unsafe {
            libc::ioctl(
                self.raw.as_raw_fd(),
                SIOCSIFFLAGS as _,
                &request as *const IfReq,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names_must_fit_the_kernel_limit() {
        assert!(IfReq::with_name("tun0").is_ok());
        assert!(IfReq::with_name("a-name-that-is-way-too-long-for-ifnamsiz").is_err());
    }

    #[test]
    fn an_ifreq_name_round_trips_without_its_nul() {
        let request = IfReq::with_name("ordnz0").expect("fits");
        assert_eq!(request.name(), "ordnz0");
    }

    #[test]
    #[ignore = "needs /dev/net/tun and CAP_NET_ADMIN; run inside the Linux container"]
    fn a_tun_device_is_created_with_its_mtu_and_disappears_when_dropped() {
        // The name carries the process id so parallel test binaries never collide.
        let name = format!("ordnzt{}", std::process::id() % 10_000);
        let device = LinuxTun::create(&name, 1420).expect("creates the device");
        assert_eq!(device.name(), name);
        assert_eq!(device.mtu(), 1420);

        let sys = std::path::Path::new("/sys/class/net").join(&name);
        assert!(sys.exists(), "the kernel exposes the interface");
        let mtu = std::fs::read_to_string(sys.join("mtu")).expect("mtu is readable");
        assert_eq!(mtu.trim(), "1420");

        let flags = std::fs::read_to_string(sys.join("flags")).expect("flags are readable");
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).expect("hex");
        assert_ne!(flags & (IFF_UP as u32), 0, "the interface is up");

        drop(device);
        let mut gone = false;
        for _ in 0..50 {
            if !sys.exists() {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(gone, "dropping the descriptor removes the interface");
    }
}
