//! Outer transports: dialing and accepting byte streams.
//!
//! Invariants: a transport moves bytes and reports capabilities; it knows nothing about the
//! protocol framed inside it. TLS is the client-only TLS 1.3 stack in [`tls`] (ADR-0012):
//! pure Rust on the workspace crypto stack plus `ml-kem`, with a ClientHello builder for
//! REALITY and browser fingerprint profiles.

use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::{OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};

pub mod grpc;
pub mod httpupgrade;
pub mod quic;
pub mod rustls_provider;
pub mod tls;
pub mod ws;
pub mod xhttp;

/// Process-wide Linux `SO_MARK` backend used by the daemon when the helper owns
/// the network capability.
#[cfg(target_os = "linux")]
pub trait SocketMarker: Send + Sync {
    /// Mark the socket open at `descriptor` with `mark`.
    fn mark(&self, descriptor: RawFd, mark: u32) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
static SOCKET_MARKER: RwLock<Option<Arc<dyn SocketMarker>>> = RwLock::new(None);

/// Install or clear the process-wide Linux socket marker backend.
///
/// Without a backend, marking a socket calls `SO_MARK` directly (requiring the process to
/// hold `CAP_NET_RAW` or `CAP_NET_ADMIN`). The desktop daemon installs a helper-backed
/// backend so the privileged helper applies the mark to descriptors passed over its
/// authenticated Unix socket instead of granting capabilities to the daemon.
///
/// # Errors
///
/// Returns an I/O error when the marker lock is poisoned.
#[cfg(target_os = "linux")]
pub fn set_socket_marker(marker: Option<Arc<dyn SocketMarker>>) -> io::Result<()> {
    let mut guard = SOCKET_MARKER
        .write()
        .map_err(|_| io::Error::other("socket marker lock poisoned"))?;
    *guard = marker;
    Ok(())
}

#[cfg(target_os = "linux")]
fn active_socket_marker() -> io::Result<Option<Arc<dyn SocketMarker>>> {
    SOCKET_MARKER
        .read()
        .map(|guard| guard.clone())
        .map_err(|_| io::Error::other("socket marker lock poisoned"))
}

/// Apply a Linux `SO_MARK` value to an open socket descriptor.
///
/// Uses the installed [`SocketMarker`] backend when present, otherwise calls
/// `setsockopt(SO_MARK)` directly. Callers must keep `descriptor` open for the whole call.
///
/// # Errors
///
/// Returns an I/O error when the marker backend or `setsockopt` fails, or `Unsupported`
/// on non-Linux targets.
#[cfg(target_os = "linux")]
pub fn apply_socket_mark(descriptor: RawFd, mark: u32) -> io::Result<()> {
    if let Some(marker) = active_socket_marker()? {
        return marker.mark(descriptor, mark);
    }
    // SAFETY: the caller keeps the descriptor open and mark lives for the whole call.
    let result = unsafe {
        libc::setsockopt(
            descriptor,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Apply a socket mark without blocking an async executor on helper IPC.
///
/// # Errors
///
/// Returns an error when the helper task or the mark operation fails.
#[cfg(target_os = "linux")]
pub async fn apply_socket_mark_async(descriptor: OwnedFd, mark: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    if let Some(marker) = active_socket_marker()? {
        return tokio::task::spawn_blocking(move || marker.mark(descriptor.as_raw_fd(), mark))
            .await
            .map_err(|error| io::Error::other(format!("socket marker task failed: {error}")))?;
    }
    apply_socket_mark(descriptor.as_raw_fd(), mark)
}

/// How a dial should behave.
#[derive(Debug, Clone)]
pub struct TcpOptions {
    /// Disable Nagle's algorithm; a proxy carries small request headers that must not wait.
    pub nodelay: bool,
    /// Give up after this long. Zero means "no timeout".
    pub connect_timeout: Duration,
    /// Source address to bind before connecting, for a per-user egress.
    pub bind: Option<IpAddr>,
    /// Network interface name to bind the socket to before connecting (`SO_BINDTODEVICE`
    /// on Linux, `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS).
    pub interface: Option<String>,
    /// Linux firewall mark (SO_MARK) set before connecting, so policy routing can keep
    /// the transport on the physical path instead of the tunnel. Unsupported elsewhere.
    pub mark: Option<u32>,
}

impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            nodelay: true,
            connect_timeout: Duration::from_secs(10),
            bind: None,
            interface: None,
            mark: None,
        }
    }
}

/// Dial a TCP connection.
///
/// # Errors
///
/// Returns the connection error, or [`io::ErrorKind::TimedOut`] when the dial exceeds
/// `options.connect_timeout`.
pub async fn dial(address: SocketAddr, options: TcpOptions) -> io::Result<TcpStream> {
    let connect = async {
        if options.bind.is_none() && options.interface.is_none() && options.mark.is_none() {
            return TcpStream::connect(address).await;
        }
        let socket = match address {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if let Some(bind) = options.bind {
            socket.bind(SocketAddr::new(bind, 0))?;
        }
        #[cfg(target_os = "linux")]
        if let Some(mark) = options.mark {
            use std::os::fd::AsFd as _;
            let descriptor = socket.as_fd().try_clone_to_owned()?;
            apply_socket_mark_async(descriptor, mark).await?;
        }
        #[cfg(not(target_os = "linux"))]
        if options.mark.is_some() {
            Err::<(), io::Error>(io::Error::new(
                io::ErrorKind::Unsupported,
                "socket marks are only implemented on Linux",
            ))?;
        }
        apply_socket_egress(&socket, address.is_ipv4(), options.interface.as_deref())?;
        socket.connect(address).await
    };
    let stream = if options.connect_timeout.is_zero() {
        connect.await?
    } else {
        match tokio::time::timeout(options.connect_timeout, connect).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connecting to {address} timed out"),
                ));
            }
        }
    };
    stream.set_nodelay(options.nodelay)?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn apply_socket_egress(socket: &TcpSocket, _ipv4: bool, interface: Option<&str>) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd as _;

    let descriptor = socket.as_raw_fd();
    if let Some(interface) = interface {
        let interface = interface.trim();
        if interface.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress interface name is empty",
            ));
        }
        let name = CString::new(interface).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress interface contains a NUL byte",
            )
        })?;
        // SAFETY: descriptor is open and the NUL-terminated interface name is valid for
        // the duration of the call.
        let result = unsafe {
            libc::setsockopt(
                descriptor,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn apply_socket_egress(socket: &TcpSocket, ipv4: bool, interface: Option<&str>) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd as _;

    if let Some(interface) = interface {
        let interface = interface.trim();
        if interface.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress interface name is empty",
            ));
        }
        let name = CString::new(interface).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress interface contains a NUL byte",
            )
        })?;
        // SAFETY: name is a NUL-terminated C string; if_nametoindex has no other
        // preconditions and returns 0 for an unknown interface.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown network interface `{interface}`"),
            ));
        }
        let (level, option) = if ipv4 {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
        };
        // SAFETY: descriptor is an open socket and index lives for the whole call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&index as *const libc::c_uint).cast(),
                std::mem::size_of_val(&index) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn apply_socket_egress(
    _socket: &TcpSocket,
    _ipv4: bool,
    interface: Option<&str>,
) -> io::Result<()> {
    if interface.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface egress options are not supported on this platform",
        ));
    }
    Ok(())
}

/// Check whether this process may set the given firewall mark on a socket.
///
/// # Errors
///
/// Returns the OS error when the process lacks the capability or the platform has no
/// SO_MARK; callers must not claim the transport is protected when this fails.
pub fn verify_socket_mark(mark: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let descriptor = create_stream_socket(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        apply_socket_mark(descriptor.as_raw_fd(), mark)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mark;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socket marks are only implemented on Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn create_stream_socket(address: SocketAddr) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    let domain = match address {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: socket has no preconditions beyond the documented flags; the returned
    // descriptor is checked and owned immediately.
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a fresh descriptor owned by nobody else.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
}

/// Bind a listener for an inbound.
///
/// # Errors
///
/// Returns the bind error, for example when the port is already in use.
pub async fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(address).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_dialed_connection_carries_bytes() {
        let listener = listen("127.0.0.1:0".parse().expect("fixture address"))
            .await
            .expect("listener binds");
        let address = listener.local_addr().expect("local address");

        let server = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.expect("accepts");
            let mut buffer = [0_u8; 5];
            stream.read_exact(&mut buffer).await.expect("reads");
            assert_eq!(&buffer, b"hello");
            stream.write_all(b"world").await.expect("writes");
        });

        let mut stream = dial(address, TcpOptions::default()).await.expect("dials");
        stream.write_all(b"hello").await.expect("writes");
        let mut buffer = [0_u8; 5];
        stream.read_exact(&mut buffer).await.expect("reads");
        assert_eq!(&buffer, b"world");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn a_dial_can_bind_a_source_address() {
        let listener = listen("127.0.0.1:0".parse().expect("fixture address"))
            .await
            .expect("listener binds");
        let address = listener.local_addr().expect("local address");
        let server = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.expect("accepts");
            drop(stream);
        });
        let options = TcpOptions {
            bind: Some("127.0.0.1".parse().expect("source")),
            ..TcpOptions::default()
        };
        let stream = dial(address, options)
            .await
            .expect("dials from the bound source");
        assert_eq!(
            stream.local_addr().expect("local address").ip().to_string(),
            "127.0.0.1"
        );
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn a_dial_to_a_closed_port_fails_quickly() {
        let listener = listen("127.0.0.1:0".parse().expect("fixture address"))
            .await
            .expect("listener binds");
        let address = listener.local_addr().expect("local address");
        drop(listener);

        let options = TcpOptions {
            nodelay: true,
            connect_timeout: Duration::from_millis(500),
            bind: None,
            interface: None,
            mark: None,
        };
        assert!(dial(address, options).await.is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_dial_can_bind_an_egress_interface() {
        let listener = listen("127.0.0.1:0".parse().expect("fixture address"))
            .await
            .expect("listener binds");
        let address = listener.local_addr().expect("local address");
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let options = TcpOptions {
            interface: Some(interface.to_string()),
            connect_timeout: Duration::from_secs(2),
            ..TcpOptions::default()
        };
        let stream = match dial(address, options).await {
            Ok(stream) => stream,
            Err(error)
                if cfg!(target_os = "linux") && error.kind() == io::ErrorKind::PermissionDenied =>
            {
                // CI runners without CAP_NET_RAW cannot use SO_BINDTODEVICE.
                return;
            }
            Err(error) => panic!("dials through the loopback interface: {error}"),
        };
        assert!(stream.peer_addr().is_ok());
        let (_accepted, _) = listener.accept().await.expect("accepts");
    }

    #[tokio::test]
    async fn an_unknown_egress_interface_fails_closed() {
        let listener = listen("127.0.0.1:0".parse().expect("fixture address"))
            .await
            .expect("listener binds");
        let address = listener.local_addr().expect("local address");
        let options = TcpOptions {
            interface: Some("ordonnanz-no-such-if0".to_string()),
            connect_timeout: Duration::from_millis(500),
            ..TcpOptions::default()
        };
        let error = dial(address, options)
            .await
            .expect_err("unknown interface must fail before connect");
        assert!(
            error.kind() == io::ErrorKind::NotFound
                || error.kind() == io::ErrorKind::InvalidInput
                || error.kind() == io::ErrorKind::Unsupported
                || error.raw_os_error().is_some(),
            "{error:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_socket_marker_handles_so_mark_requests() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMarker(AtomicUsize);

        impl SocketMarker for CountingMarker {
            fn mark(&self, descriptor: RawFd, mark: u32) -> io::Result<()> {
                assert!(descriptor >= 0);
                assert_eq!(mark, 31);
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let marker = Arc::new(CountingMarker(AtomicUsize::new(0)));
        let backend: Arc<dyn SocketMarker> = marker.clone();
        set_socket_marker(Some(backend)).expect("installs marker");
        let result = verify_socket_mark(31);
        set_socket_marker(None).expect("clears marker");
        result.expect("marker backend handles SO_MARK verification");
        assert_eq!(marker.0.load(Ordering::SeqCst), 1);
    }
}
