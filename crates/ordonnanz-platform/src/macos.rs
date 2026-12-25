//! macOS platform backend: `utun` packet device, route commands, DNS settings and a PF
//! anchor drop rule behind the [`Platform`] seam.
//!
//! On macOS the only distributable system-wide packet tunnel is a Network Extension
//! (`NEPacketTunnelProvider`) signed as a system extension; this module provides the
//! backend used by a privileged helper or native integration tests. It handles the 4-byte
//! `utun` address-family header, runs route and PF commands, and sets DNS through
//! SystemConfiguration. The privileged utun test is `#[ignore]` and requires root.

use std::ffi::CString;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};

use ordonnanz_client_core::platform::{
    Family, Ipv6Policy, Platform, PlatformError, PlatformState, TunnelPlan,
};
use ordonnanz_client_core::tun::{BoxFuture, TunDevice};
use tokio::io::unix::AsyncFd;

const PROXY_COMMAND_WORKERS: usize = 8;
const PF_SYSTEM: libc::c_int = 32;
const SYSPROTO_CONTROL: libc::c_int = 2;
const AF_SYS_CONTROL: u8 = 2;
const UTUN_OPT_IFNAME: libc::c_int = 2;
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
const AF_INET: u32 = 2;
const AF_INET6: u32 = 30;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// The 4-byte address-family header prepended to a packet on the `utun` device.
pub fn utun_family_header(ip_version: u8) -> io::Result<[u8; 4]> {
    match ip_version {
        4 => Ok(AF_INET.to_be_bytes()),
        6 => Ok(AF_INET6.to_be_bytes()),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported IP version nibble {other}"),
        )),
    }
}

/// Strip the 4-byte `utun` address-family header, returning the IP packet slice.
///
/// # Errors
///
/// Returns an invalid-data error for a short buffer or a family other than IPv4/IPv6.
pub fn strip_utun_header(packet: &[u8]) -> io::Result<&[u8]> {
    if packet.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun packet is shorter than its 4-byte family header",
        ));
    }
    let family = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    if family != AF_INET && family != AF_INET6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown utun address family {family}"),
        ));
    }
    Ok(&packet[4..])
}

/// A macOS `utun` device created through the kernel control socket.
///
/// The descriptor stays raw while the helper only owns it for passing; the data-plane side
/// registers it lazily with `AsyncFd` on the first packet operation, inside its Tokio
/// runtime. Packet reads and writes use one syscall per packet so the 4-byte family header
/// and IP payload are never split across separate `utun` packets.
pub struct UtunDevice {
    fd: Option<OwnedFd>,
    async_fd: Option<AsyncFd<OwnedFd>>,
    name: String,
    mtu: usize,
}

impl UtunDevice {
    /// Open a new `utun` interface and set its MTU.
    ///
    /// # Errors
    ///
    /// Returns the kernel error when the process lacks privilege or the control socket is
    /// unavailable.
    pub fn create(mtu: u16, network: &MacosNetwork) -> io::Result<Self> {
        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        for (index, byte) in UTUN_CONTROL_NAME.as_bytes().iter().enumerate() {
            info.ctl_name[index] = *byte as libc::c_char;
        }
        // SAFETY: `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` has no preconditions; the
        // returned descriptor is checked and immediately owned.
        let raw = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a valid open descriptor; setting close-on-exec has no other
        // preconditions and failure is harmless for a descriptor this short-lived.
        unsafe {
            libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        // SAFETY: `raw` is a fresh descriptor owned by nobody else.
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `info` is a correctly sized `ctl_info` for CTLIOCGINFO.
        if unsafe { libc::ioctl(descriptor.as_raw_fd(), CTLIOCGINFO as _, &mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let address = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: AF_SYS_CONTROL,
            ss_sysaddr: AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };
        // SAFETY: `address` is a valid sockaddr_ctl for the connected control socket.
        let connected = unsafe {
            libc::connect(
                descriptor.as_raw_fd(),
                (&address as *const SockaddrCtl).cast(),
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
        if connected < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut name_buffer = [0_u8; 32];
        let mut length = name_buffer.len() as libc::socklen_t;
        // SAFETY: the buffer and length are valid for UTUN_OPT_IFNAME.
        let named = unsafe {
            libc::getsockopt(
                descriptor.as_raw_fd(),
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name_buffer.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if named < 0 {
            return Err(io::Error::last_os_error());
        }
        let name_len = name_buffer
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name_buffer.len());
        let name = String::from_utf8_lossy(&name_buffer[..name_len]).into_owned();
        network.set_interface(&name, mtu)?;
        Ok(Self {
            fd: Some(descriptor),
            async_fd: None,
            name,
            mtu: usize::from(mtu),
        })
    }

    /// Wrap a `utun` descriptor received from a privileged helper.
    pub fn from_fd(fd: OwnedFd, name: String, mtu: u16) -> Self {
        Self {
            fd: Some(fd),
            async_fd: None,
            name,
            mtu: usize::from(mtu),
        }
    }

    /// The descriptor to pass to the unprivileged data-plane process.
    pub fn raw_fd(&self) -> RawFd {
        if let Some(async_fd) = &self.async_fd {
            return async_fd.as_raw_fd();
        }
        if let Some(fd) = &self.fd {
            return fd.as_raw_fd();
        }
        -1
    }

    fn ensure_async_fd(&mut self) -> io::Result<&AsyncFd<OwnedFd>> {
        if self.async_fd.is_none() {
            let fd = self
                .fd
                .take()
                .ok_or_else(|| io::Error::other("utun descriptor is unavailable"))?;
            set_nonblocking(fd.as_raw_fd())?;
            // SAFETY: `fd` is an owned descriptor that stays open and unchanged for the
            // entire lifetime of the `AsyncFd` stored in this struct.
            self.async_fd = Some(unsafe { AsyncFd::register(fd)? });
        }
        self.async_fd
            .as_ref()
            .ok_or_else(|| io::Error::other("utun descriptor is unavailable"))
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a valid descriptor owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is valid and `flags` came from the same descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_utun_once(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buffer` is valid writable memory and `fd` is a valid utun descriptor.
    let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

fn write_utun_once(fd: RawFd, frame: &[u8]) -> io::Result<usize> {
    // SAFETY: `frame` is valid readable memory and `fd` is a valid utun descriptor.
    let written = unsafe { libc::write(fd, frame.as_ptr().cast(), frame.len()) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(written as usize)
}

/// Build the `ifconfig` arguments assigning an IPv4 CIDR to a `utun` interface.
pub fn utun_address_args(interface: &str, cidr: &str) -> io::Result<Vec<String>> {
    let (address, prefix) = cidr.split_once('/').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface address `{cidr}` is not in CIDR form"),
        )
    })?;
    let address: std::net::Ipv4Addr = address.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface address `{cidr}` is not an IPv4 address"),
        )
    })?;
    let prefix: u32 = prefix.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface prefix `{cidr}` is invalid"),
        )
    })?;
    if prefix > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface prefix `{cidr}` exceeds 32"),
        ));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let local = u32::from(address);
    let network = local & mask;
    let peer_candidate = if network.wrapping_add(1) == local {
        network.wrapping_add(2)
    } else {
        network.wrapping_add(1)
    };
    let peer = std::net::Ipv4Addr::from(peer_candidate);
    let mask = std::net::Ipv4Addr::from(mask);
    Ok(vec![
        interface.to_string(),
        "inet".to_string(),
        address.to_string(),
        peer.to_string(),
        "netmask".to_string(),
        mask.to_string(),
        "up".to_string(),
    ])
}

/// Parse `networksetup -getdnsservers <service>` output into server entries.
pub fn parse_networksetup_dns(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

/// Parse the default-route interface from `route -n get default` output.
pub fn parse_default_route_interface(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let value = line.trim().strip_prefix("interface:")?.trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// Parse the default-route gateway from `route -n get default` output.
pub fn parse_default_route_gateway(output: &str) -> Option<IpAddr> {
    output.lines().find_map(|line| {
        let value = line.trim().strip_prefix("gateway:")?.trim();
        let value = value.split('%').next()?;
        value.parse().ok()
    })
}

/// Snapshot of the host's current default route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultRoute {
    /// Outgoing physical interface, when a default route exists.
    pub interface: Option<String>,
    /// Numeric gateway address, when the default route has one.
    pub gateway: Option<IpAddr>,
}

impl DefaultRoute {
    /// Human-readable summary for logs and connection diagnostics.
    pub fn summary(&self) -> String {
        match (&self.interface, self.gateway) {
            (Some(interface), Some(gateway)) => format!("{interface} via {gateway}"),
            (Some(interface), None) => interface.clone(),
            (None, _) => "no default route".to_string(),
        }
    }

    /// Whether a usable default route exists.
    pub fn is_available(&self) -> bool {
        self.interface.is_some()
    }
}

/// Parse the physical default route from `netstat -rn -f inet` output.
///
/// The tunnel installs its own default-like routes: interface-scoped physical defaults
/// (`I` flag), split `0.0.0.0/1` and `128.0.0.0/1` routes, and link-layer defaults. Prefer
/// an unscoped gateway default, but accept an interface-scoped gateway default (for example
/// the physical default installed by the helper) when no unscoped one remains. Link-layer
/// defaults (`link#...`) and loopback are not physical internet paths.
pub fn parse_route_table_default(table: &str) -> Option<DefaultRoute> {
    let mut scoped = None;
    for line in table.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 4 || columns[0] != "default" {
            continue;
        }
        let (gateway, flags, interface) = (columns[1], columns[2], columns[3]);
        if !flags.contains('U') || !flags.contains('G') || interface == "lo0" {
            continue;
        }
        let Ok(gateway) = gateway.parse::<IpAddr>() else {
            continue;
        };
        let candidate = DefaultRoute {
            interface: Some(interface.to_string()),
            gateway: Some(gateway),
        };
        if flags.contains('I') {
            if scoped.is_none() {
                scoped = Some(candidate);
            }
            continue;
        }
        return Some(candidate);
    }
    scoped
}

/// Read the host's physical default route, ignoring routes installed by the tunnel.
///
/// `route -n get default` can return the tunnel interface or no route once the helper has
/// installed its interface-scoped physical default and split default routes, so the helper
/// and health monitor read the routing table instead.
///
/// A missing default route is reported as an empty snapshot so monitors can distinguish
/// "network offline" from an `netstat` execution failure.
///
/// # Errors
///
/// Returns an I/O error when the routing table cannot be read.
pub fn default_route_snapshot() -> io::Result<DefaultRoute> {
    let output = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()?;
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Ok(parse_route_table_default(&stdout).unwrap_or_default());
    }
    let output = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()?;
    if !output.status.success() {
        return Ok(DefaultRoute::default());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(DefaultRoute {
        interface: parse_default_route_interface(&stdout),
        gateway: parse_default_route_gateway(&stdout),
    })
}

/// Parse the system resolver addresses from `scutil --dns` output.
///
/// Only unscoped default resolvers are used; domain-scoped resolvers (split DNS, mDNS or
/// reverse lookup zones) must not answer general local queries. Loopback, link-local,
/// unspecified, multicast and broadcast addresses are skipped.
pub fn parse_scutil_dns_servers(output: &str) -> Vec<IpAddr> {
    fn usable(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_link_local()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
            }
            IpAddr::V6(ip) => {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && (ip.segments()[0] & 0xffc0) != 0xfe80
            }
        }
    }

    let mut servers: Vec<IpAddr> = Vec::new();
    let mut block: Vec<IpAddr> = Vec::new();
    let mut scoped_block = false;
    let finish_block = |servers: &mut Vec<IpAddr>, block: &mut Vec<IpAddr>, scoped: &mut bool| {
        if !*scoped {
            for address in block.drain(..) {
                if !servers.contains(&address) {
                    servers.push(address);
                }
            }
        }
        block.clear();
        *scoped = false;
    };

    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("resolver #") {
            finish_block(&mut servers, &mut block, &mut scoped_block);
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            if key == "domain" {
                scoped_block = true;
            }
            if key == "options" && value.split_whitespace().any(|word| word == "mdns") {
                scoped_block = true;
            }
            if key.starts_with("nameserver[") {
                let Ok(address) = value.trim().parse::<IpAddr>() else {
                    continue;
                };
                if usable(address) && !block.contains(&address) {
                    block.push(address);
                }
            }
        }
    }
    finish_block(&mut servers, &mut block, &mut scoped_block);
    servers
}

/// Read the host's current system resolver addresses before DNS capture is installed.
///
/// # Errors
///
/// Returns an I/O error when `scutil` cannot be executed.
pub fn system_dns_servers() -> io::Result<Vec<IpAddr>> {
    let output = Command::new("/usr/sbin/scutil").arg("--dns").output()?;
    if output.status.success() {
        let parsed = parse_scutil_dns_servers(&String::from_utf8_lossy(&output.stdout));
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    let route = default_route_snapshot().unwrap_or_default();
    Ok(route.gateway.into_iter().collect())
}

/// Detect the current default-route interface (`en0`, `en1`, ...).
///
/// # Errors
///
/// Returns an I/O error when `route` fails or reports no default interface.
pub fn default_route_interface() -> io::Result<String> {
    default_route_snapshot()?
        .interface
        .ok_or_else(|| io::Error::other("route -n get default did not name an interface"))
}

/// Detect the current IPv4 default-route gateway address, when one is numeric.
///
/// # Errors
///
/// Returns an I/O error when `route` fails.
pub fn default_route_gateway() -> io::Result<Option<IpAddr>> {
    Ok(default_route_snapshot()?.gateway)
}

/// Bind a socket to one interface (`IP_BOUND_IF` / `IPV6_BOUND_IF`).
///
/// Used by the daemon's direct-bypass sockets so they leave the physical interface without
/// installing a host route that would steal established TUN flows.
///
/// # Errors
///
/// Returns an I/O error for an invalid interface name or failed `setsockopt`.
pub fn bind_socket_to_interface(fd: RawFd, interface: &str, ipv6: bool) -> io::Result<()> {
    let name = CString::new(interface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name has a NUL"))?;
    // SAFETY: `name` is a valid NUL-terminated interface name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    // SAFETY: `fd` is a valid socket descriptor and `index` points to a valid u32 option value.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&index as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Build the interface-scoped default-route arguments used by direct-bypass sockets.
///
/// The scoped default route is only used by sockets bound to the physical interface with
/// `IP_BOUND_IF`, so daemon direct sockets bypass the split tunnel routes without changing
/// normal application routing or adding/removing routes for each destination.
pub fn direct_default_route_args(
    action: &str,
    physical: &str,
    gateway: Option<IpAddr>,
) -> io::Result<Vec<String>> {
    let gateway = gateway.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct route needs a physical gateway",
        )
    })?;
    let mut args = vec!["-n".to_string(), action.to_string()];
    if gateway.is_ipv6() {
        args.push("-inet6".to_string());
    }
    args.extend([
        "-net".to_string(),
        "default".to_string(),
        "-ifscope".to_string(),
        physical.to_string(),
        gateway.to_string(),
    ]);
    Ok(args)
}

/// Build the host-route arguments that pin or unpin the server through the physical side.
pub fn permit_route_args(
    action: &str,
    server: SocketAddr,
    physical: &str,
    gateway: Option<IpAddr>,
) -> Vec<String> {
    let mut args = vec!["-n".to_string(), action.to_string()];
    if server.is_ipv6() {
        args.push("-inet6".to_string());
    }
    args.extend(["-host".to_string(), server.ip().to_string()]);
    match gateway.filter(|gateway| gateway.is_ipv4() == server.ip().is_ipv4()) {
        Some(gateway) => args.push(gateway.to_string()),
        None => args.extend(["-interface".to_string(), physical.to_string()]),
    }
    args
}

impl TunDevice for UtunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let frame_len = self.mtu.saturating_add(4);
            let async_fd = self.ensure_async_fd()?;
            let mut frame = vec![0_u8; frame_len];
            let read = loop {
                let mut guard = async_fd.readable().await?;
                match guard.try_io(|inner| read_utun_once(inner.as_raw_fd(), &mut frame)) {
                    Ok(Ok(read)) => break read,
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(error)) => return Err(error),
                    Err(_would_block) => continue,
                }
            };
            if read == 0 {
                return Ok(0);
            }
            let packet = strip_utun_header(&frame[..read]).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("utun header is invalid: {error}"),
                )
            })?;
            if packet.len() > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "utun packet does not fit the provided buffer",
                ));
            }
            buffer[..packet.len()].copy_from_slice(packet);
            Ok(packet.len())
        })
    }

    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let version = packet.first().map_or(0, |byte| byte >> 4);
            let header = utun_family_header(version)?;
            let mut frame = Vec::with_capacity(packet.len() + 4);
            frame.extend_from_slice(&header);
            frame.extend_from_slice(packet);
            let async_fd = self.ensure_async_fd()?;
            loop {
                let mut guard = async_fd.writable().await?;
                match guard.try_io(|inner| write_utun_once(inner.as_raw_fd(), &frame)) {
                    Ok(Ok(written)) if written == frame.len() => return Ok(()),
                    Ok(Ok(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short utun packet write",
                        ));
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(error)) => return Err(error),
                    Err(_would_block) => continue,
                }
            }
        })
    }
}

/// Build the `route` arguments for a default route.
pub fn default_route_args(action: &str, family: Family, interface: &str) -> Vec<String> {
    let mut args = vec!["-n".to_string(), action.to_string()];
    if family == Family::V6 {
        args.push("-inet6".to_string());
    }
    args.extend([
        "-net".to_string(),
        "default".to_string(),
        "-interface".to_string(),
        interface.to_string(),
    ]);
    args
}

/// Build the `route` arguments for an IPv6 blackhole default route.
pub fn blackhole_route_args(action: &str) -> Vec<String> {
    vec![
        "-n".to_string(),
        action.to_string(),
        "-inet6".to_string(),
        "-net".to_string(),
        "default".to_string(),
        "-blackhole".to_string(),
    ]
}

/// The system PF configuration loaded at boot.
const PF_CONF: &str = "/etc/pf.conf";
/// The PF anchor owned by ordonnanz.
const PF_ANCHOR: &str = "ordonnanz";
/// Anchor statement inserted into the active main ruleset.
const PF_ANCHOR_STATEMENT: &str = "anchor \"ordonnanz\"";

/// Build the PF ruleset for the `ordonnanz` anchor.
///
/// Each transport permit allows the permit address on any port: the macOS permit route pins
/// the whole server address to the physical interface, so a port-scoped pass rule drops
/// every other service on that address (for example a provider panel) instead of letting it
/// reach the tunnel. Only the configured server addresses receive that address-wide pass.
pub fn pf_rules(interface: &str, permits: &[SocketAddr]) -> String {
    pf_rules_with_private_direct(interface, permits, false)
}

fn pf_rules_with_private_direct(
    interface: &str,
    permits: &[SocketAddr],
    private_direct: bool,
) -> String {
    let mut rules =
        String::from("table <ordonnanz_direct> persist\nblock drop all\npass on lo0 all\n");
    rules.push_str(&format!(
        "pass out on {interface} all keep state (if-bound)\n"
    ));
    rules.push_str("pass out quick proto { tcp udp } to <ordonnanz_direct> keep state\n");
    if private_direct {
        for cidr in crate::PRIVATE_NETWORK_CIDRS {
            rules.push_str(&format!("pass out quick to {cidr} keep state\n"));
        }
    }
    for permit in permits {
        rules.push_str(&format!(
            "pass out quick proto {{ tcp udp }} to {} keep state\n",
            permit.ip()
        ));
    }
    rules
}

/// Whether a PF main ruleset already evaluates the `ordonnanz` anchor.
pub fn pf_main_has_anchor(rules: &str) -> bool {
    rules.lines().map(str::trim).any(|line| {
        !line.starts_with('#')
            && (line == PF_ANCHOR_STATEMENT
                || line
                    .strip_prefix(PF_ANCHOR_STATEMENT)
                    .is_some_and(|rest| rest.starts_with(' ')))
    })
}

/// Append the `ordonnanz` anchor point to a PF configuration when missing.
///
/// The system `/etc/pf.conf` is never rewritten: the helper loads this augmented ruleset
/// into the kernel for the active session and restarts from `/etc/pf.conf` on teardown.
pub fn pf_main_rules_with_anchor(conf: &str) -> String {
    if pf_main_has_anchor(conf) {
        return conf.to_string();
    }
    let mut rules = conf.to_string();
    if !rules.is_empty() && !rules.ends_with('\n') {
        rules.push('\n');
    }
    rules.push_str(PF_ANCHOR_STATEMENT);
    rules.push('\n');
    rules
}

fn pf_anchor_args(action: &str) -> Vec<String> {
    vec!["-a".to_string(), PF_ANCHOR.to_string(), action.to_string()]
}

/// One external command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCall {
    /// Program name.
    pub program: String,
    /// Arguments.
    pub args: Vec<String>,
    /// Standard input, when supplied.
    pub stdin: Option<String>,
}

/// Executes platform commands, injectable for tests.
pub trait CommandRunner: Send + Sync {
    /// Run a command and return stdout on success.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when launch, input or the exit status fails.
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String>;
}

/// The system command runner using `std::process::Command`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

fn system_program(program: &str) -> &str {
    match program {
        "route" => "/sbin/route",
        "ifconfig" => "/sbin/ifconfig",
        "networksetup" => "/usr/sbin/networksetup",
        "netstat" => "/usr/sbin/netstat",
        "scutil" => "/usr/sbin/scutil",
        "pfctl" => "/sbin/pfctl",
        other => other,
    }
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
        let executable = system_program(program);
        let mut command = Command::new(executable);
        command.args(args);
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn()?;
        if let Some(input) = stdin {
            if let Some(mut pipe) = child.stdin.take() {
                use std::io::Write as _;
                pipe.write_all(input.as_bytes())?;
            }
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "{executable} failed: {}",
                stderr.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// macOS route, DNS and PF command layer.
#[derive(Debug, Clone, Default)]
pub struct MacosNetwork {
    interface: Option<String>,
    permit: Option<SocketAddr>,
}

impl MacosNetwork {
    /// A network command layer with no interface bound yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The bound tunnel interface.
    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// Bind the tunnel interface name used by route and PF commands.
    pub fn bind_interface(&mut self, interface: &str) {
        self.interface = Some(interface.to_string());
    }

    /// The last permitted server endpoint.
    pub fn permit(&self) -> Option<SocketAddr> {
        self.permit
    }

    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
        SystemRunner.run(program, args, stdin)
    }

    /// Configure an interface address, MTU and up state.
    ///
    /// # Errors
    ///
    /// Returns the `ifconfig` failure.
    pub fn set_interface(&self, interface: &str, mtu: u16) -> io::Result<()> {
        let _ = self.run(
            "ifconfig",
            &[
                interface.to_string(),
                "mtu".to_string(),
                mtu.to_string(),
                "up".to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    /// Assign an IPv4 CIDR address to a `utun` interface.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for malformed CIDRs or the `ifconfig` failure.
    pub fn set_address(&self, interface: &str, cidr: &str) -> io::Result<()> {
        let args = utun_address_args(interface, cidr)?;
        let _ = self.run("ifconfig", &args, None)?;
        Ok(())
    }

    /// Add the two /1 IPv4 routes that override the default without replacing it, plus the
    /// fail-closed IPv6 blackhole route.
    ///
    /// # Errors
    ///
    /// Returns the `route` failure for the first route that cannot be installed.
    pub fn add_split_default_routes(&self, interface: &str) -> io::Result<()> {
        for destination in ["0.0.0.0/1", "128.0.0.0/1"] {
            let args = vec![
                "-n".to_string(),
                "add".to_string(),
                "-net".to_string(),
                destination.to_string(),
                "-interface".to_string(),
                interface.to_string(),
            ];
            let _ = self.run("route", &args, None)?;
        }
        let _ = self.run("route", &blackhole_route_args("add"), None)?;
        Ok(())
    }

    /// Remove the /1 IPv4 routes and IPv6 blackhole added by
    /// [`Self::add_split_default_routes`], ignoring routes already gone.
    pub fn remove_split_default_routes(&self, interface: &str) {
        for destination in ["0.0.0.0/1", "128.0.0.0/1"] {
            let args = vec![
                "-n".to_string(),
                "delete".to_string(),
                "-net".to_string(),
                destination.to_string(),
                "-interface".to_string(),
                interface.to_string(),
            ];
            let _ = self.run("route", &args, None);
        }
        let _ = self.run("route", &blackhole_route_args("delete"), None);
    }

    /// Apply the PF anchor ruleset and enable PF.
    ///
    /// # Errors
    ///
    /// Returns the `pfctl` failure.
    pub fn apply_pf(&self, interface: &str, permits: &[SocketAddr]) -> io::Result<()> {
        self.ensure_main_anchor()?;
        let rules = pf_rules(interface, permits);
        let mut args = pf_anchor_args("-f");
        args.push("-".to_string());
        let _ = self.run("pfctl", &args, Some(&rules))?;
        let _ = self.run("pfctl", &["-E".to_string()], None)?;
        Ok(())
    }

    fn ensure_main_anchor(&self) -> io::Result<()> {
        let active = self.run("pfctl", &["-sr".to_string()], None)?;
        if pf_main_has_anchor(&active) {
            return Ok(());
        }
        let conf = std::fs::read_to_string(PF_CONF)?;
        let rules = pf_main_rules_with_anchor(&conf);
        let _ = self.run("pfctl", &["-f".to_string(), "-".to_string()], Some(&rules))?;
        Ok(())
    }

    /// Flush the PF anchor and restore the system main ruleset when it referenced it.
    ///
    /// # Errors
    ///
    /// Returns the `pfctl` failure.
    pub fn clear_pf(&self) -> io::Result<()> {
        let _ = self.run(
            "pfctl",
            &[
                "-a".to_string(),
                "ordonnanz".to_string(),
                "-t".to_string(),
                "ordonnanz_direct".to_string(),
                "-T".to_string(),
                "flush".to_string(),
            ],
            None,
        );
        let mut args = pf_anchor_args("-F");
        args.push("all".to_string());
        let _ = self.run("pfctl", &args, None)?;
        let active = self
            .run("pfctl", &["-sr".to_string()], None)
            .unwrap_or_default();
        if pf_main_has_anchor(&active) {
            let _ = self.run("pfctl", &["-f".to_string(), PF_CONF.to_string()], None)?;
        }
        Ok(())
    }
}

#[path = "macos_dns.rs"]
mod dns;

/// A [`Platform`] implementation using macOS routes, SystemConfiguration DNS and PF.
pub struct MacosPlatform<R = SystemRunner> {
    runner: R,
    network: MacosNetwork,
    physical_interface: Option<String>,
    physical_gateway: Option<IpAddr>,
    state: PlatformState,
    dns_capture: dns::DnsCapture,
    test_socket_permits: std::collections::BTreeSet<(u32, u16, SocketAddr, bool)>,
    holding_profile_switch: bool,
    persistent_kill_switch: bool,
    defer_direct_during_switch: bool,
    allow_all_direct: bool,
    private_direct: bool,
}

impl MacosPlatform<SystemRunner> {
    /// A platform backed by the real system commands.
    pub fn new() -> Self {
        Self::with_runner(SystemRunner)
    }
}

impl Default for MacosPlatform<SystemRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> MacosPlatform<R> {
    /// Build the platform with an injected command runner.
    pub fn with_runner(runner: R) -> Self {
        Self {
            runner,
            network: MacosNetwork::new(),
            physical_interface: None,
            physical_gateway: None,
            state: PlatformState {
                enabled_families: vec![Family::V4, Family::V6],
                ipv6: Ipv6Policy::Block,
                ..PlatformState::default()
            },
            dns_capture: dns::DnsCapture::default(),
            test_socket_permits: Default::default(),
            holding_profile_switch: false,
            persistent_kill_switch: false,
            defer_direct_during_switch: false,
            allow_all_direct: false,
            private_direct: false,
        }
    }

    /// Bind the tunnel interface used by route, DNS and PF actions.
    pub fn set_interface(&mut self, interface: &str) {
        self.network.bind_interface(interface);
    }

    /// Set the physical interface used for the server permit route.
    pub fn set_physical_interface(&mut self, interface: &str) {
        self.physical_interface = Some(interface.to_string());
    }

    /// Permit all outbound traffic on the physical interface for Optimizer-only mode.
    pub fn set_allow_all_direct(&mut self, enabled: bool) {
        self.allow_all_direct = enabled;
    }

    /// Permit built-in private IPv4/IPv6 ranges through the PF guard without adding routes.
    ///
    /// # Errors
    ///
    /// Returns a PF error when the active anchor cannot be replaced; the previous setting is
    /// restored.
    pub fn set_private_direct(&mut self, enabled: bool) -> Result<(), PlatformError> {
        if self.private_direct == enabled {
            return Ok(());
        }
        self.private_direct = enabled;
        if !self.state.drop_rule && !self.holding_profile_switch {
            return Ok(());
        }
        if let Err(error) = self.replace_pf_anchor() {
            self.private_direct = !enabled;
            return Err(error);
        }
        Ok(())
    }

    /// Set or clear the physical default-route gateway used for the server permit route.
    pub fn set_physical_gateway(&mut self, gateway: Option<IpAddr>) {
        self.physical_gateway = gateway;
    }

    /// Add the interface-scoped physical default route used by direct-bypass sockets.
    ///
    /// # Errors
    ///
    /// Returns the `route` failure.
    pub fn add_scoped_default_route(
        &self,
        physical: &str,
        gateway: Option<IpAddr>,
    ) -> Result<(), PlatformError> {
        let delete_args = direct_default_route_args("delete", physical, gateway)
            .map_err(|error| PlatformError::Refused(format!("direct default route: {error}")))?;
        let _ = self.run("route", &delete_args, None);
        let add_args = direct_default_route_args("add", physical, gateway)
            .map_err(|error| PlatformError::Refused(format!("direct default route: {error}")))?;
        let _ = self.run("route", &add_args, None)?;
        Ok(())
    }

    /// Remove the interface-scoped physical default route used by direct sockets.
    pub fn remove_scoped_default_route(&self, physical: &str, gateway: Option<IpAddr>) {
        if let Ok(args) = direct_default_route_args("delete", physical, gateway) {
            let _ = self.run("route", &args, None);
        }
    }

    /// Stage host routes and publish all new transport permits in one PF anchor update.
    ///
    /// # Errors
    ///
    /// Returns the failed route or PF operation and rolls back newly staged routes.
    pub fn install_transport_permits(
        &mut self,
        servers: &[SocketAddr],
    ) -> Result<(), PlatformError> {
        let previous = self.state.permits.clone();
        let physical = self.physical_interface.clone().ok_or_else(|| {
            PlatformError::Refused(
                "macOS physical interface is not set for the server permit".to_string(),
            )
        })?;
        let mut staged: Vec<Vec<String>> = Vec::new();
        let mut replacement = previous.clone();
        for server in servers.iter().copied() {
            if replacement.contains(&server) {
                continue;
            }
            if !replacement.iter().any(|entry| entry.ip() == server.ip()) {
                let delete_args =
                    permit_route_args("delete", server, &physical, self.physical_gateway);
                let _ = self.run("route", &delete_args, None);
                let add_args = permit_route_args("add", server, &physical, self.physical_gateway);
                if let Err(error) = self.run("route", &add_args, None) {
                    for args in staged {
                        let _ = self.run("route", &args, None);
                    }
                    return Err(error);
                }
                staged.push(delete_args);
            }
            replacement.push(server);
        }
        if replacement == previous {
            return Ok(());
        }
        self.state.permits = replacement;
        if let Err(error) = self.refresh_pf() {
            self.state.permits = previous;
            let _ = self.refresh_pf();
            for args in staged {
                let _ = self.run("route", &args, None);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Revoke the session's transport exceptions in one PF update before removing routes.
    ///
    /// # Errors
    ///
    /// A failed firewall update retains the permit list so cleanup can retry.
    pub fn revoke_transport_permits(&mut self) -> Result<(), PlatformError> {
        if self.state.permits.is_empty() {
            return Ok(());
        }
        let permits = std::mem::take(&mut self.state.permits);
        if let Err(error) = self.refresh_pf() {
            self.state.permits = permits;
            return Err(error);
        }
        let mut removed = std::collections::BTreeSet::new();
        for server in permits {
            if removed.insert(server.ip()) {
                self.delete_permit_route(server);
            }
        }
        Ok(())
    }

    fn delete_permit_route(&self, server: SocketAddr) {
        let args = match self.physical_interface.as_deref() {
            Some(physical) => permit_route_args("delete", server, physical, self.physical_gateway),
            None => {
                let mut args = vec!["-n".to_string(), "delete".to_string()];
                if server.is_ipv6() {
                    args.push("-inet6".to_string());
                }
                args.extend(["-host".to_string(), server.ip().to_string()]);
                args
            }
        };
        // A network change can already have removed this host route.
        let _ = self.run("route", &args, None);
    }

    /// Permit direct-bypass traffic to one destination address in PF.
    ///
    /// # Errors
    ///
    /// Returns the PF refresh failure.
    pub fn allow_direct_destination(&mut self, ip: IpAddr) -> Result<(), PlatformError> {
        let _ = self.run(
            "pfctl",
            &[
                "-a".to_string(),
                "ordonnanz".to_string(),
                "-t".to_string(),
                "ordonnanz_direct".to_string(),
                "-T".to_string(),
                "add".to_string(),
                ip.to_string(),
            ],
            None,
        )?;
        Ok(())
    }

    /// The underlying command-layer settings.
    pub fn network(&self) -> &MacosNetwork {
        &self.network
    }

    fn interface(&self) -> Result<String, PlatformError> {
        self.network.interface().map(str::to_string).ok_or_else(|| {
            PlatformError::Refused("macOS tunnel interface is not bound yet".to_string())
        })
    }

    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<String, PlatformError> {
        self.runner
            .run(program, args, stdin)
            .map_err(|error| PlatformError::Refused(format!("{program}: {error}")))
    }

    /// Reserve DNS recovery ownership before a helper session changes the network.
    ///
    /// # Errors
    /// Returns an error if another helper owns DNS or stale DNS cannot be recovered.
    pub fn reserve_dns_capture(&mut self) -> Result<(), PlatformError> {
        self.dns_capture
            .acquire()
            .map_err(|error| PlatformError::Refused(format!("DNS ownership: {error}")))
    }

    /// Release DNS ownership after all saved addresses have been restored.
    pub fn release_dns_capture_reservation(&mut self) {
        self.dns_capture.release();
    }

    /// Restore the DNS server addresses changed by the current tunnel.
    ///
    /// # Errors
    /// Returns an error if macOS cannot restore or apply the saved DNS settings.
    pub fn restore_dns_capture(&mut self) -> Result<(), PlatformError> {
        self.dns_capture
            .restore()
            .map_err(|error| PlatformError::Refused(format!("DNS restoration: {error}")))?;
        self.state.dns_capture.clear();
        Ok(())
    }

    /// Set a temporary PF permit for one user, protocol, source port and remote endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the tunnel guard or physical interface is unavailable, the request
    /// is invalid or PF cannot install the replacement rules.
    pub fn set_test_socket_permit(
        &mut self,
        uid: u32,
        source_port: u16,
        destination: SocketAddr,
        udp: bool,
        enabled: bool,
    ) -> Result<(), PlatformError> {
        let permit = (uid, source_port, destination, udp);
        let guarded_dns = self.holding_profile_switch
            && self.persistent_kill_switch
            && udp
            && destination.port() == 53;
        if (!self.state.drop_rule && !guarded_dns)
            || self.physical_interface.is_none()
            || (self.persistent_kill_switch && !guarded_dns)
        {
            return Err(PlatformError::Refused(
                "the tunnel firewall is unavailable".into(),
            ));
        }
        if source_port < 1024
            || destination.port() == 0
            || destination.ip().is_loopback()
            || destination.ip().is_multicast()
            || destination.ip().is_unspecified()
        {
            return Err(PlatformError::Refused("invalid test socket permit".into()));
        }
        let changed = if enabled {
            if self.test_socket_permits.len() >= 128 && !self.test_socket_permits.contains(&permit)
            {
                return Err(PlatformError::Refused(
                    "test socket permit limit reached".into(),
                ));
            }
            self.test_socket_permits.insert(permit)
        } else {
            self.test_socket_permits.remove(&permit)
        };
        if changed {
            if let Err(error) = self.replace_pf_anchor() {
                if enabled {
                    self.test_socket_permits.remove(&permit);
                } else {
                    self.test_socket_permits.insert(permit);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Keep a labelled PF block across connection and helper restarts.
    pub fn configure_persistent_kill_switch(&mut self, enabled: bool) {
        self.persistent_kill_switch = enabled;
        if enabled {
            self.defer_direct_during_switch = true;
        }
    }

    /// Reuse an already loaded persistent block without re-enabling PF.
    pub fn adopt_persistent_kill_switch(&mut self) {
        self.configure_persistent_kill_switch(true);
        self.holding_profile_switch = true;
    }

    /// Remove all DNS bootstrap socket permits while preserving the persistent block.
    ///
    /// # Errors
    ///
    /// Returns an error when PF cannot update the anchor or close a DNS state.
    pub fn clear_kill_switch_bootstrap(&mut self) -> Result<(), PlatformError> {
        if self.test_socket_permits.is_empty() {
            return Ok(());
        }
        let permits = std::mem::take(&mut self.test_socket_permits);
        if let Err(error) = self.replace_pf_anchor() {
            self.test_socket_permits = permits;
            return Err(error);
        }
        self.close_profile_switch_states(
            permits.into_iter().map(|(_, _, endpoint, _)| endpoint.ip()),
        )
    }

    /// End existing host connections when first turning on the system-wide block.
    ///
    /// # Errors
    ///
    /// Returns a PF error if previously established states could not be cleared.
    pub fn close_existing_connections(&self) -> Result<(), PlatformError> {
        for subnet in ["0.0.0.0/0", "::/0"] {
            self.run("pfctl", &["-k".into(), subnet.into()], None)?;
        }
        Ok(())
    }

    /// Replace the session anchor with a block that can survive tunnel teardown.
    ///
    /// # Errors
    ///
    /// Returns an error when PF cannot install the block.
    pub fn hold_profile_switch(&mut self) -> Result<(), PlatformError> {
        let already_guarded = self.state.drop_rule || self.holding_profile_switch;
        self.holding_profile_switch = true;
        if already_guarded {
            self.replace_pf_anchor()
        } else {
            let result = self.refresh_pf();
            if result.is_err() {
                self.holding_profile_switch = false;
            }
            result
        }
    }

    /// Keep direct bypass disabled when creating the replacement tunnel.
    pub fn defer_profile_switch_direct(&mut self) {
        self.defer_direct_during_switch = true;
    }

    /// Publish direct permits only once the replacement tunnel is ready.
    ///
    /// # Errors
    ///
    /// Returns an error when PF cannot update the direct table or anchor.
    pub fn finish_profile_switch_direct(
        &mut self,
        destinations: &[IpAddr],
    ) -> Result<(), PlatformError> {
        let args = ["-a", PF_ANCHOR, "-t", "ordonnanz_direct", "-T", "flush"].map(str::to_owned);
        self.run("pfctl", &args, None)?;
        for ip in destinations {
            self.allow_direct_destination(*ip)?;
        }
        self.defer_direct_during_switch = false;
        if let Err(error) = self.replace_pf_anchor() {
            self.defer_direct_during_switch = true;
            return Err(error);
        }
        Ok(())
    }

    /// Close existing PF states to destinations previously permitted by this tunnel.
    ///
    /// # Errors
    ///
    /// Returns an error when PF cannot remove one of these states.
    pub fn close_profile_switch_states(
        &self,
        destinations: impl IntoIterator<Item = IpAddr>,
    ) -> Result<(), PlatformError> {
        let destinations: std::collections::BTreeSet<_> = destinations
            .into_iter()
            .chain(self.state.permits.iter().map(|permit| permit.ip()))
            .chain(
                self.test_socket_permits
                    .iter()
                    .map(|(_, _, permit, _)| permit.ip()),
            )
            .filter(|ip| !ip.is_loopback())
            .collect();
        for ip in destinations {
            let subnet = if ip.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
            self.run(
                "pfctl",
                &["-k".into(), subnet.into(), "-k".into(), ip.to_string()],
                None,
            )?;
        }
        Ok(())
    }

    fn refresh_pf(&self) -> Result<(), PlatformError> {
        let active = self.run("pfctl", &["-sr".to_string()], None)?;
        if !pf_main_has_anchor(&active) {
            let conf = std::fs::read_to_string(PF_CONF)
                .map_err(|error| PlatformError::Refused(format!("pf.conf: {error}")))?;
            let main_rules = pf_main_rules_with_anchor(&conf);
            let _ = self.run(
                "pfctl",
                &["-f".to_string(), "-".to_string()],
                Some(&main_rules),
            )?;
        }
        self.replace_pf_anchor()?;
        let _ = self.run("pfctl", &["-E".to_string()], None)?;
        Ok(())
    }

    fn replace_pf_anchor(&self) -> Result<(), PlatformError> {
        const DIRECT_RULE: &str =
            "pass out quick proto { tcp udp } to <ordonnanz_direct> keep state\n";
        let mut rules = if self.holding_profile_switch {
            "pass quick on lo0 all\n".to_string()
        } else {
            let interface = self.interface()?;
            let include_private = self.private_direct
                && !self.persistent_kill_switch
                && !self.defer_direct_during_switch;
            let rules =
                pf_rules_with_private_direct(&interface, &self.state.permits, include_private);
            let rules = if self.defer_direct_during_switch {
                rules.replace(DIRECT_RULE, "")
            } else {
                rules
            };
            if self.persistent_kill_switch {
                rules
                    .replace("block drop all\n", "")
                    .replace("pass on lo0 all", "pass quick on lo0 all")
                    .replace("pass out on ", "pass out quick on ")
            } else {
                rules
            }
        };
        if self.allow_all_direct
            && let Some(physical) = &self.physical_interface
        {
            rules.push_str(&format!(
                "pass out quick on {physical} all keep state (if-bound)\n"
            ));
        }
        if let Some(physical) = &self.physical_interface {
            use std::fmt::Write as _;
            for (uid, source_port, destination, udp) in &self.test_socket_permits {
                let family = if destination.is_ipv4() {
                    "inet"
                } else {
                    "inet6"
                };
                let protocol = if *udp { "udp" } else { "tcp" };
                let _ = writeln!(
                    rules,
                    "pass out quick on {physical} {family} proto {protocol} from any port {source_port} to {} port {} user {uid} keep state",
                    destination.ip(),
                    destination.port(),
                );
            }
        }
        if self.persistent_kill_switch {
            rules.push_str("block drop quick all label \"ordonnanz-kill-switch\"\n");
        } else if self.holding_profile_switch {
            rules.push_str("block drop quick all\n");
        }
        let mut args = pf_anchor_args("-f");
        args.push("-".to_string());
        let _ = self.run("pfctl", &args, Some(&rules))?;
        Ok(())
    }
}

impl<R: CommandRunner> Platform for MacosPlatform<R> {
    fn install_drop_rule(&mut self) -> Result<(), PlatformError> {
        self.refresh_pf()?;
        self.state.drop_rule = true;
        self.state.drop_rule_persistent = false;
        Ok(())
    }

    fn apply_routes(&mut self, plan: &TunnelPlan) -> Result<(), PlatformError> {
        let interface = self.interface()?;
        for family in &plan.families {
            let args = default_route_args("add", *family, &interface);
            let _ = self.run("route", &args, None)?;
        }
        if plan.ipv6 == Ipv6Policy::Block {
            let args = blackhole_route_args("add");
            let _ = self.run("route", &args, None)?;
            if !self.state.blocked_families.contains(&Family::V6) {
                self.state.blocked_families.push(Family::V6);
            }
        }
        self.state.routed_families = plan.families.clone();
        self.state.ipv6 = plan.ipv6;
        Ok(())
    }

    fn install_dns_capture(&mut self, ports: &[u16]) -> Result<(), PlatformError> {
        if ports.iter().any(|port| *port != 53) {
            return Err(PlatformError::Refused(
                "macOS resolver settings cannot capture a port other than 53 without a Network Extension".to_string(),
            ));
        }
        if ports.is_empty() {
            return self.restore_dns_capture();
        }
        self.dns_capture
            .install()
            .map_err(|error| PlatformError::Refused(format!("DNS capture: {error}")))?;
        self.state.dns_capture = ports.to_vec();
        Ok(())
    }

    fn install_permit(&mut self, server: SocketAddr) -> Result<(), PlatformError> {
        self.install_transport_permits(&[server])
    }

    fn remove_routes(&mut self) -> Result<(), PlatformError> {
        let interface = self.interface()?;
        for family in self.state.routed_families.clone() {
            let args = default_route_args("delete", family, &interface);
            let _ = self.run("route", &args, None)?;
        }
        if self.state.blocked_families.contains(&Family::V6) {
            let args = blackhole_route_args("delete");
            let _ = self.run("route", &args, None)?;
            self.state.blocked_families.clear();
        }
        self.restore_dns_capture()?;
        self.state.routed_families.clear();
        Ok(())
    }

    fn remove_permit(&mut self) -> Result<(), PlatformError> {
        let permit = self.state.permits.pop();
        if let Some(server) = permit {
            // The old route may already be gone after a network switch; PF must still be
            // refreshed so the old permit is removed.
            if !self
                .state
                .permits
                .iter()
                .any(|entry| entry.ip() == server.ip())
            {
                self.delete_permit_route(server);
            }
            self.refresh_pf()?;
        }
        Ok(())
    }

    fn state(&self) -> &PlatformState {
        &self.state
    }
}

/// Flush the PF anchor without going through the stateful wrapper.
///
/// # Errors
///
/// Returns the `pfctl` error when the anchor cannot be cleared.
pub fn clear_pf_anchor() -> io::Result<()> {
    MacosNetwork::new().clear_pf()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyEndpoint {
    enabled: bool,
    server: Option<String>,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceProxyState {
    service: String,
    web: ProxyEndpoint,
    secure: ProxyEndpoint,
    socks: ProxyEndpoint,
}

fn parse_proxy_output(output: &str) -> ProxyEndpoint {
    let mut enabled = false;
    let mut server = None;
    let mut port = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Enabled" => enabled = value.eq_ignore_ascii_case("yes"),
            "Server" => {
                if !value.is_empty() {
                    server = Some(value.to_string());
                }
            }
            "Port" => port = value.parse::<u16>().ok(),
            _ => {}
        }
    }
    ProxyEndpoint {
        enabled,
        server,
        port,
    }
}

fn service_for_device(order: &str, device: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for raw in order.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix('(') {
            if let Some((index, name)) = rest.split_once(") ") {
                current = if index.trim() == "*" {
                    None
                } else {
                    Some(name.trim().to_string())
                };
                continue;
            }
        }
        if let Some(service) = &current {
            if let Some(marker) = line.find("Device: ") {
                let found = line[marker + "Device: ".len()..]
                    .trim_end_matches(')')
                    .trim();
                if found == device {
                    return Some(service.clone());
                }
            }
        }
    }
    None
}

/// Run independent command jobs with bounded concurrency while preserving item order.
fn parallel_map<T, R, F>(items: &[T], workers: usize, job: F) -> io::Result<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> io::Result<R> + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let workers = workers.clamp(1, items.len());
    let next = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel::<(usize, io::Result<R>)>();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let sender = sender.clone();
            let next = &next;
            let job = &job;
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= items.len() {
                        break;
                    }
                    let result = job(&items[index]);
                    if sender.send((index, result)).is_err() {
                        break;
                    }
                }
            });
        }
    });
    drop(sender);
    let mut slots: Vec<Option<R>> = (0..items.len()).map(|_| None).collect();
    let mut first_error = None;
    for (index, result) in receiver {
        match result {
            Ok(value) => {
                if let Some(slot) = slots.get_mut(index) {
                    *slot = Some(value);
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    let mut output = Vec::with_capacity(items.len());
    for slot in slots {
        match slot {
            Some(value) => output.push(value),
            None => {
                return Err(io::Error::other(
                    "proxy command worker did not return a result",
                ));
            }
        }
    }
    Ok(output)
}

/// Snapshot-backed controller for macOS system proxy settings via `networksetup`.
pub struct MacosSystemProxy<R = SystemRunner> {
    runner: R,
    snapshot: Mutex<Option<Vec<ServiceProxyState>>>,
}

impl MacosSystemProxy<SystemRunner> {
    /// Build a controller using the system `networksetup` command.
    pub fn new() -> Self {
        Self::with_runner(SystemRunner)
    }
}

impl Default for MacosSystemProxy<SystemRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> MacosSystemProxy<R> {
    /// Build a controller with an injected command runner.
    pub fn with_runner(runner: R) -> Self {
        Self {
            runner,
            snapshot: Mutex::new(None),
        }
    }

    fn run(&self, args: &[String]) -> io::Result<String> {
        self.runner.run("networksetup", args, None)
    }

    fn services(&self) -> io::Result<Vec<String>> {
        let listing = self.run(&["-listallnetworkservices".to_string()])?;
        let services: Vec<String> = listing
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|name| !name.is_empty() && !name.starts_with('*'))
            .map(str::to_string)
            .collect();
        if services.is_empty() {
            return Err(io::Error::other("no macOS network services found"));
        }
        Ok(services)
    }

    fn read_endpoint(&self, flag: &str, service: &str) -> io::Result<ProxyEndpoint> {
        self.run(&[flag.to_string(), service.to_string()])
            .map(|output| parse_proxy_output(&output))
    }

    fn target_services(&self) -> io::Result<Vec<String>> {
        if let Ok(route) = self.runner.run(
            "route",
            &["-n".to_string(), "get".to_string(), "default".to_string()],
            None,
        ) {
            let interface = route.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("interface:")
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            });
            if let Some(interface) = interface {
                if let Ok(order) = self.run(&["-listnetworkserviceorder".to_string()]) {
                    if let Some(service) = service_for_device(&order, interface) {
                        return Ok(vec![service]);
                    }
                }
            }
        }
        self.services()
    }

    fn snapshot(&self) -> io::Result<Vec<ServiceProxyState>> {
        let services = self.target_services()?;
        parallel_map(&services, PROXY_COMMAND_WORKERS, |service| {
            Ok(ServiceProxyState {
                web: self.read_endpoint("-getwebproxy", service)?,
                secure: self.read_endpoint("-getsecurewebproxy", service)?,
                socks: self.read_endpoint("-getsocksfirewallproxy", service)?,
                service: service.clone(),
            })
        })
    }

    fn apply_endpoint(
        &self,
        service: &str,
        set_flag: &str,
        state_flag: &str,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        let _ = self.run(&[
            set_flag.to_string(),
            service.to_string(),
            host.to_string(),
            port.to_string(),
        ])?;
        let _ = self.run(&[
            state_flag.to_string(),
            service.to_string(),
            "on".to_string(),
        ])?;
        Ok(())
    }

    fn restore_endpoint(
        &self,
        service: &str,
        set_flag: &str,
        state_flag: &str,
        endpoint: &ProxyEndpoint,
    ) -> io::Result<()> {
        if endpoint.enabled {
            if let (Some(server), Some(port)) = (&endpoint.server, endpoint.port) {
                let _ = self.run(&[
                    set_flag.to_string(),
                    service.to_string(),
                    server.clone(),
                    port.to_string(),
                ])?;
                let _ = self.run(&[
                    state_flag.to_string(),
                    service.to_string(),
                    "on".to_string(),
                ])?;
                return Ok(());
            }
        }
        let _ = self.run(&[
            state_flag.to_string(),
            service.to_string(),
            "off".to_string(),
        ])?;
        Ok(())
    }

    fn restore_service(&self, state: &ServiceProxyState) -> io::Result<()> {
        let mut first_error = None;
        for result in [
            self.restore_endpoint(
                &state.service,
                "-setwebproxy",
                "-setwebproxystate",
                &state.web,
            ),
            self.restore_endpoint(
                &state.service,
                "-setsecurewebproxy",
                "-setsecurewebproxystate",
                &state.secure,
            ),
            self.restore_endpoint(
                &state.service,
                "-setsocksfirewallproxy",
                "-setsocksfirewallproxystate",
                &state.socks,
            ),
        ] {
            if let Err(error) = result {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn restore_states(&self, states: &[ServiceProxyState]) {
        let _ = parallel_map(states, PROXY_COMMAND_WORKERS, |state| {
            self.restore_service(state)
        });
    }

    /// Point HTTP, HTTPS and SOCKS system proxies at `host:port`, remembering prior values.
    ///
    /// # Errors
    ///
    /// Returns an error when listing or reading services fails before changes or when
    /// applying any change fails; on failure every service is restored.
    pub fn enable(&self, host: &str, port: u16) -> io::Result<()> {
        if host.trim().is_empty() || port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system proxy host and port are required",
            ));
        }
        let mut guard = match self.snapshot.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.is_some() {
            return Ok(());
        }
        let states = self.snapshot()?;
        let apply = || -> io::Result<()> {
            parallel_map(&states, PROXY_COMMAND_WORKERS, |state| {
                self.apply_endpoint(
                    &state.service,
                    "-setwebproxy",
                    "-setwebproxystate",
                    host,
                    port,
                )?;
                self.apply_endpoint(
                    &state.service,
                    "-setsecurewebproxy",
                    "-setsecurewebproxystate",
                    host,
                    port,
                )?;
                self.apply_endpoint(
                    &state.service,
                    "-setsocksfirewallproxy",
                    "-setsocksfirewallproxystate",
                    host,
                    port,
                )?;
                Ok(())
            })
            .map(|_| ())
        };
        if let Err(error) = apply() {
            self.restore_states(&states);
            return Err(error);
        }
        *guard = Some(states);
        Ok(())
    }

    /// Restore the system proxy settings captured by the last successful `enable`.
    ///
    /// # Errors
    ///
    /// Returns an error when restoring a service command fails; remaining services are
    /// still restored before the snapshot is cleared.
    pub fn disable(&self) -> io::Result<()> {
        let mut guard = match self.snapshot.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(states) = guard.take() else {
            return Ok(());
        };
        parallel_map(&states, PROXY_COMMAND_WORKERS, |state| {
            self.restore_service(state)
        })
        .map(|_| ())
    }

    /// Disable enabled proxy endpoints on every network service that points at `host:port`.
    ///
    /// Returns whether any matching endpoint was disabled.
    ///
    /// This is a best-effort recovery path for an interrupted session whose in-memory
    /// snapshot was lost: it only touches endpoints already pointing at the stale listener.
    ///
    /// # Errors
    ///
    /// Returns the first command failure after attempting every matching endpoint.
    pub fn clear_matching(&self, host: &str, port: u16) -> io::Result<bool> {
        if host.trim().is_empty() || port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system proxy host and port are required",
            ));
        }
        let services = self.services()?;
        parallel_map(&services, PROXY_COMMAND_WORKERS, |service| {
            let mut first_error = None;
            let mut cleared = false;
            for (get_flag, set_state_flag) in [
                ("-getwebproxy", "-setwebproxystate"),
                ("-getsecurewebproxy", "-setsecurewebproxystate"),
                ("-getsocksfirewallproxy", "-setsocksfirewallproxystate"),
            ] {
                match self.read_endpoint(get_flag, service) {
                    Ok(endpoint) => {
                        if endpoint.enabled
                            && endpoint.server.as_deref() == Some(host)
                            && endpoint.port == Some(port)
                        {
                            if let Err(error) = self.run(&[
                                set_state_flag.to_string(),
                                service.clone(),
                                "off".to_string(),
                            ]) {
                                if first_error.is_none() {
                                    first_error = Some(error);
                                }
                            } else {
                                cleared = true;
                            }
                        }
                    }
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            match first_error {
                Some(error) => Err(error),
                None => Ok(cleared),
            }
        })
        .map(|services| services.into_iter().any(|cleared| cleared))
    }

    /// Whether a proxy snapshot is currently applied by this controller.
    pub fn is_enabled(&self) -> bool {
        match self.snapshot.lock() {
            Ok(guard) => guard.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<CommandCall>>>,
        services: &'static str,
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
            self.calls.lock().expect("lock").push(CommandCall {
                program: program.to_string(),
                args: args.to_vec(),
                stdin: stdin.map(str::to_string),
            });
            if program == "networksetup"
                && args.first().map(String::as_str) == Some("-listallnetworkservices")
            {
                return Ok(self.services.to_string());
            }
            Ok(String::new())
        }
    }

    #[test]
    fn direct_only_pf_rules_allow_physical_interface_egress() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = MacosPlatform::with_runner(RecordingRunner {
            calls: Arc::clone(&calls),
            services: "",
        });
        platform.set_interface("utun9");
        platform.set_physical_interface("en0");
        platform.set_allow_all_direct(true);
        platform.replace_pf_anchor().expect("optimizer PF");
        let calls = calls.lock().unwrap();
        let rules = calls
            .iter()
            .find_map(|call| call.stdin.as_deref())
            .expect("pf rules");
        assert!(rules.contains("pass out on utun9 all keep state (if-bound)"));
        assert!(rules.contains("pass out quick on en0 all keep state (if-bound)"));
    }

    #[test]
    fn private_direct_pf_rules_cover_builtin_ranges_and_respect_switches() {
        let rules = pf_rules_with_private_direct("utun7", &[], true);
        for cidr in crate::PRIVATE_NETWORK_CIDRS {
            assert!(
                rules.contains(&format!("pass out quick to {cidr} keep state\n")),
                "missing private permit for {cidr}: {rules}"
            );
        }
        let without = pf_rules_with_private_direct("utun7", &[], false);
        assert!(!without.contains("192.168.0.0/16"));
        assert!(!without.contains("fc00::/7"));

        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = MacosPlatform::with_runner(RecordingRunner {
            calls: Arc::clone(&calls),
            services: "",
        });
        platform.set_interface("utun9");
        platform.set_physical_interface("en0");
        platform.install_drop_rule().expect("guard");
        platform
            .set_private_direct(true)
            .expect("enable private direct");
        let enabled = calls
            .lock()
            .expect("calls")
            .iter()
            .rev()
            .find_map(|call| call.stdin.clone())
            .expect("PF rules");
        assert!(enabled.contains("pass out quick to 10.0.0.0/8 keep state\n"));
        assert!(enabled.contains("pass out quick to fe80::/10 keep state\n"));

        platform.configure_persistent_kill_switch(true);
        platform.replace_pf_anchor().expect("kill switch anchor");
        let killed = calls
            .lock()
            .expect("calls")
            .iter()
            .rev()
            .find_map(|call| call.stdin.clone())
            .expect("PF rules");
        assert!(
            !killed.contains("192.168.0.0/16"),
            "kill switch must block direct private traffic: {killed}"
        );
        assert!(killed.ends_with("block drop quick all label \"ordonnanz-kill-switch\"\n"));

        platform.configure_persistent_kill_switch(false);
        platform
            .set_private_direct(false)
            .expect("disable private direct");
        let disabled = calls
            .lock()
            .expect("calls")
            .iter()
            .rev()
            .find_map(|call| call.stdin.clone())
            .expect("PF rules");
        assert!(!disabled.contains("192.168.0.0/16"));

        platform
            .set_private_direct(true)
            .expect("re-enable private direct");
        platform.defer_profile_switch_direct();
        platform.replace_pf_anchor().expect("deferred anchor");
        let deferred = calls
            .lock()
            .expect("calls")
            .iter()
            .rev()
            .find_map(|call| call.stdin.clone())
            .expect("PF rules");
        assert!(!deferred.contains("192.168.0.0/16"));
        assert!(!deferred.contains("to <ordonnanz_direct>"));
        platform
            .finish_profile_switch_direct(&[])
            .expect("publish private direct");
        let published = calls
            .lock()
            .expect("calls")
            .iter()
            .rev()
            .find_map(|call| call.stdin.clone())
            .expect("PF rules");
        assert!(published.contains("pass out quick to 192.168.0.0/16 keep state\n"));
    }

    #[test]
    fn persistent_kill_switch_limits_idle_dns_to_the_reserved_socket() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = MacosPlatform::with_runner(RecordingRunner {
            calls: Arc::clone(&calls),
            services: "",
        });
        platform.adopt_persistent_kill_switch();
        platform.set_physical_interface("en0");
        platform.replace_pf_anchor().expect("idle block");
        let resolver = "192.0.2.53:53".parse().unwrap();
        assert!(
            platform
                .set_test_socket_permit(501, 42553, resolver, false, true)
                .is_err()
        );
        assert!(
            platform
                .set_test_socket_permit(501, 42553, "192.0.2.53:443".parse().unwrap(), true, true)
                .is_err()
        );
        platform
            .set_test_socket_permit(501, 42553, resolver, true, true)
            .unwrap();
        platform.clear_kill_switch_bootstrap().unwrap();
        let calls = calls.lock().unwrap();
        let rules: Vec<_> = calls
            .iter()
            .filter_map(|call| call.stdin.as_deref())
            .collect();
        assert_eq!(rules.len(), 3);
        assert!(rules.iter().all(|rules| rules.contains("block drop quick all label \"ordonnanz-kill-switch\"")));
        assert!(!rules[0].contains("192.0.2.53"));
        assert!(
            rules[1].contains(
                "on en0 inet proto udp from any port 42553 to 192.0.2.53 port 53 user 501"
            )
        );
        assert!(!rules[2].contains("192.0.2.53"));
        assert!(
            calls
                .iter()
                .any(|call| call.args == ["-k", "0.0.0.0/0", "-k", "192.0.2.53"])
        );
    }

    #[test]
    fn persistent_kill_switch_allows_the_tunnel_without_a_direct_bypass_lane() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = MacosPlatform::with_runner(RecordingRunner {
            calls: Arc::clone(&calls),
            services: "",
        });
        platform.set_interface("utun9");
        platform.set_physical_interface("en0");
        platform.configure_persistent_kill_switch(true);
        platform
            .install_transport_permits(&["192.0.2.9:443".parse().unwrap()])
            .unwrap();
        let calls = calls.lock().unwrap();
        let rules = calls
            .iter()
            .rev()
            .find_map(|call| call.stdin.as_deref())
            .unwrap();
        assert!(rules.contains("pass out quick on utun9 all keep state (if-bound)"));
        assert!(rules.contains("to 192.0.2.9 keep state\n"));
        assert!(!rules.contains("to 192.0.2.9 port 443"));
        assert!(!rules.contains("to <ordonnanz_direct>"));
        assert!(rules.ends_with("block drop quick all label \"ordonnanz-kill-switch\"\n"));
    }

    #[test]
    fn profile_switch_keeps_the_replacement_anchor_free_of_direct_bypass_until_ready() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = MacosPlatform::with_runner(RecordingRunner {
            calls: Arc::clone(&calls),
            services: "",
        });
        platform.set_interface("utun9");
        platform.defer_profile_switch_direct();
        platform.replace_pf_anchor().expect("replacement guard");
        let ip = "192.0.2.9".parse().expect("address");
        platform
            .finish_profile_switch_direct(&[ip])
            .expect("publish direct");
        let calls = calls.lock().expect("calls");
        let rule_loads: Vec<_> = calls
            .iter()
            .filter_map(|call| call.stdin.as_deref())
            .collect();
        assert_eq!(rule_loads.len(), 2);
        assert!(rule_loads[0].contains("pass out on utun9 all keep state (if-bound)"));
        assert!(!rule_loads[0].contains("to <ordonnanz_direct>"));
        assert!(rule_loads[1].contains("to <ordonnanz_direct>"));
        assert!(
            calls
                .iter()
                .any(|call| call.args.ends_with(&["add".into(), "192.0.2.9".into()]))
        );
    }

    #[test]
    fn transport_permits_stage_one_route_per_ip_before_updating_pf_once() {
        struct PermitRunner {
            calls: Mutex<Vec<CommandCall>>,
        }

        impl CommandRunner for PermitRunner {
            fn run(
                &self,
                program: &str,
                args: &[String],
                stdin: Option<&str>,
            ) -> io::Result<String> {
                self.calls.lock().expect("lock").push(CommandCall {
                    program: program.to_string(),
                    args: args.to_vec(),
                    stdin: stdin.map(str::to_string),
                });
                if program == "pfctl" && args == ["-sr"] {
                    return Ok("anchor \"ordonnanz\" all\n".to_string());
                }
                Ok(String::new())
            }
        }

        let mut platform = MacosPlatform::with_runner(PermitRunner {
            calls: Mutex::default(),
        });
        platform.set_interface("utun9");
        platform.set_physical_interface("en0");
        let servers = ["192.0.2.3:443", "192.0.2.3:8443", "[2001:db8::3]:443"]
            .map(|value| value.parse::<SocketAddr>().expect("socket"));
        platform
            .install_transport_permits(&servers)
            .expect("installs all");
        assert_eq!(platform.state().permits, servers);
        let calls = platform.runner.calls.lock().expect("calls");
        let route_adds = calls
            .iter()
            .filter(|call| call.program == "route" && call.args.iter().any(|arg| arg == "add"))
            .count();
        assert_eq!(route_adds, 2);
        let pf_updates: Vec<_> = calls
            .iter()
            .filter_map(|call| call.stdin.as_deref())
            .collect();
        assert_eq!(pf_updates.len(), 1);
        assert!(pf_updates[0].contains("to 192.0.2.3 keep state"));
        assert!(pf_updates[0].contains("to 2001:db8::3 keep state"));
        assert!(!pf_updates[0].contains("port 8443"));
        assert_eq!(calls[4].program, "pfctl");
        drop(calls);
        platform.runner.calls.lock().unwrap().clear();
        platform.revoke_transport_permits().unwrap();
        platform.revoke_transport_permits().unwrap();
        assert!(platform.state().permits.is_empty());
        let calls = platform.runner.calls.lock().unwrap();
        let updates: Vec<_> = calls
            .iter()
            .filter_map(|call| call.stdin.as_deref())
            .collect();
        assert_eq!(updates.len(), 1);
        assert!(!updates[0].contains("192.0.2.3"));
        assert!(!updates[0].contains("2001:db8::3"));
        assert_eq!(
            calls
                .iter()
                .filter(
                    |call| call.program == "route" && call.args.iter().any(|arg| arg == "delete")
                )
                .count(),
            2
        );
    }

    #[test]
    fn failed_cleanup_retains_transport_permits_for_retry() {
        struct FailPf;
        impl CommandRunner for FailPf {
            fn run(&self, program: &str, _: &[String], _: Option<&str>) -> io::Result<String> {
                assert_eq!(program, "pfctl");
                Err(io::Error::other("PF unavailable"))
            }
        }
        let mut platform = MacosPlatform::with_runner(FailPf);
        let server = "192.0.2.3:443".parse().unwrap();
        platform.state.permits.push(server);
        assert!(platform.revoke_transport_permits().is_err());
        assert_eq!(platform.state.permits, [server]);
    }

    #[test]
    fn active_service_lookup_matches_default_interface_and_skips_disabled_services() {
        let order = "An asterisk (*) denotes that a network service is disabled.\n(1) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(*) iPhone USB\n(Hardware Port: iPhone USB, Device: en7)\n";
        assert_eq!(service_for_device(order, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(
            service_for_device(order, "bridge0").as_deref(),
            Some("Thunderbolt Bridge")
        );
        assert_eq!(service_for_device(order, "en7"), None);
        assert_eq!(service_for_device(order, "en9"), None);
    }

    #[test]
    fn privileged_commands_never_resolve_through_path() {
        assert_eq!(system_program("route"), "/sbin/route");
        assert_eq!(system_program("ifconfig"), "/sbin/ifconfig");
        assert_eq!(system_program("networksetup"), "/usr/sbin/networksetup");
        assert_eq!(system_program("netstat"), "/usr/sbin/netstat");
        assert_eq!(system_program("scutil"), "/usr/sbin/scutil");
        assert_eq!(system_program("pfctl"), "/sbin/pfctl");
    }

    #[test]
    fn scutil_resolvers_are_parsed_without_loopback_duplicates_or_scoped_entries() {
        let output = "\
DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.85.1
  nameserver[1] : 2001:4860:4860::8888
  nameserver[2] : 192.168.85.1
  nameserver[3] : fe80::1
  if_index : 14 (en0)
  flags    : Request A records

resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 10.9.9.9

resolver #3
  domain   : corp.example
  nameserver[0] : 10.8.8.8
";
        assert_eq!(
            parse_scutil_dns_servers(output),
            vec![
                IpAddr::from([192, 168, 85, 1]),
                "2001:4860:4860::8888".parse().expect("ipv6"),
            ]
        );
        assert!(parse_scutil_dns_servers("resolver #1\n  options : mdns\n").is_empty());
    }

    #[test]
    fn physical_default_route_ignores_tunnel_scoped_and_split_routes() {
        let table = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.85.1       UGScg                 en0
default            192.168.85.1       UGScIg                en0
default            link#38            UCSIg           bridge100      !
0.0.0.0/1          link#24            USci                 utun7
128.0.0.0/1        link#24            USci                 utun7
127                127.0.0.1          UCS                   lo0
";
        assert_eq!(
            parse_route_table_default(table),
            Some(DefaultRoute {
                interface: Some("en0".to_string()),
                gateway: Some(IpAddr::from([192, 168, 85, 1])),
            })
        );
        let offline = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            link#14            UCSIg                 en0
0.0.0.0/1          link#24            USci                 utun7
128.0.0.0/1        link#24            USci                 utun7
";
        assert_eq!(parse_route_table_default(offline), None);
        let scoped_only = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.85.1       UGScIg                en0
default            link#38            UCSIg           bridge100      !
0.0.0.0/1          link#24            USci                 utun7
128.0.0.0/1        link#24            USci                 utun7
";
        assert_eq!(
            parse_route_table_default(scoped_only),
            Some(DefaultRoute {
                interface: Some("en0".to_string()),
                gateway: Some(IpAddr::from([192, 168, 85, 1])),
            })
        );
        let switched = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default           192.168.50.1       UGScg                 en1
default            192.168.50.1       UGScIg                en1
";
        assert_eq!(
            parse_route_table_default(switched),
            Some(DefaultRoute {
                interface: Some("en1".to_string()),
                gateway: Some(IpAddr::from([192, 168, 50, 1])),
            })
        );
    }

    #[test]
    fn utun_address_args_assign_a_point_to_point_address_and_mask() {
        let args = utun_address_args("utun7", "10.0.0.2/24").expect("address args");
        assert_eq!(
            args,
            vec![
                "utun7",
                "inet",
                "10.0.0.2",
                "10.0.0.1",
                "netmask",
                "255.255.255.0",
                "up"
            ]
        );
        assert!(utun_address_args("utun7", "10.0.0.2").is_err());
        assert!(utun_address_args("utun7", "not-ip/24").is_err());
        assert!(utun_address_args("utun7", "10.0.0.2/33").is_err());
    }

    #[test]
    fn default_route_parser_reads_only_the_interface_line() {
        let output = "   route to: default\ndestination: default\ninterface: en0\n";
        assert_eq!(
            parse_default_route_interface(output).as_deref(),
            Some("en0")
        );
        assert!(parse_default_route_interface("no default route").is_none());
        assert_eq!(
            parse_networksetup_dns("192.168.85.1\n1.1.1.1\n"),
            vec!["192.168.85.1".to_string(), "1.1.1.1".to_string()]
        );
        assert!(parse_networksetup_dns("There aren't any DNS Servers set on Wi-Fi.").is_empty());
    }

    #[test]
    fn default_route_gateway_parser_and_permit_route_use_explicit_gateway() {
        let output = "   route to: default\ndestination: default\n    gateway: 192.168.85.1\n  interface: en0\n";
        assert_eq!(
            parse_default_route_gateway(output),
            Some(IpAddr::from([192, 168, 85, 1]))
        );
        assert_eq!(
            parse_default_route_gateway("gateway: fe80::1%en0\n"),
            Some(IpAddr::from([0xfe80, 0, 0, 0, 0, 0, 0, 1]))
        );
        assert!(parse_default_route_gateway("gateway: link#14").is_none());
        assert_eq!(
            DefaultRoute {
                interface: Some("en0".to_string()),
                gateway: Some(IpAddr::from([192, 168, 85, 1]))
            }
            .summary(),
            "en0 via 192.168.85.1"
        );
        assert_eq!(DefaultRoute::default().summary(), "no default route");
        let server = SocketAddr::from(([203, 0, 113, 9], 443));
        assert_eq!(
            permit_route_args("add", server, "en0", Some(IpAddr::from([192, 168, 85, 1]))),
            vec!["-n", "add", "-host", "203.0.113.9", "192.168.85.1"]
        );
        assert_eq!(
            permit_route_args(
                "delete",
                server,
                "en0",
                Some(IpAddr::from([192, 168, 85, 1]))
            ),
            vec!["-n", "delete", "-host", "203.0.113.9", "192.168.85.1"]
        );
        assert_eq!(
            permit_route_args("add", server, "en0", None),
            vec!["-n", "add", "-host", "203.0.113.9", "-interface", "en0"]
        );
        assert_eq!(
            direct_default_route_args("add", "en0", Some(IpAddr::from([192, 168, 85, 1])))
                .expect("direct default route"),
            vec![
                "-n",
                "add",
                "-net",
                "default",
                "-ifscope",
                "en0",
                "192.168.85.1"
            ]
        );
    }

    #[test]
    fn utun_headers_round_trip_ipv4_and_ipv6_and_reject_bad_families() {
        let mut v4 = utun_family_header(4).expect("v4 header").to_vec();
        v4.extend_from_slice(&[0x45, 0x00, 0x00, 0x14]);
        assert_eq!(
            strip_utun_header(&v4).expect("v4 strip"),
            &[0x45, 0x00, 0x00, 0x14]
        );
        let mut v6 = utun_family_header(6).expect("v6 header").to_vec();
        v6.extend_from_slice(&[0x60, 0x00]);
        assert_eq!(strip_utun_header(&v6).expect("v6 strip"), &[0x60, 0x00]);
        assert!(utun_family_header(5).is_err());
        assert!(strip_utun_header(&[0, 0]).is_err());
        assert!(strip_utun_header(&[0, 0, 0, 9]).is_err());
    }

    #[test]
    fn route_pf_and_dns_command_shapes_are_explicit() {
        let v4 = default_route_args("add", Family::V4, "utun7");
        assert_eq!(
            v4,
            vec!["-n", "add", "-net", "default", "-interface", "utun7"]
        );
        let v6 = default_route_args("delete", Family::V6, "utun7");
        assert_eq!(
            v6,
            vec![
                "-n",
                "delete",
                "-inet6",
                "-net",
                "default",
                "-interface",
                "utun7"
            ]
        );
        assert_eq!(
            blackhole_route_args("add"),
            vec!["-n", "add", "-inet6", "-net", "default", "-blackhole"]
        );
        let rules = pf_rules("utun7", &[SocketAddr::from(([203, 0, 113, 9], 443))]);
        assert!(rules.contains("block drop all\n"));
        assert!(rules.contains("table <ordonnanz_direct> persist\n"));
        assert!(
            rules.contains("pass out quick proto { tcp udp } to <ordonnanz_direct> keep state\n")
        );
        assert!(rules.contains("pass on lo0 all\n"));
        assert!(rules.contains("pass out on utun7 all keep state (if-bound)\n"));
        assert!(rules.contains("pass out quick proto { tcp udp } to 203.0.113.9 keep state\n"));
        assert!(!rules.contains("192.168.0.0/16"));
        assert!(pf_main_has_anchor(
            "anchor \"com.apple/*\"\nanchor \"ordonnanz\"\n"
        ));
        assert!(!pf_main_has_anchor(
            "# anchor \"ordonnanz\"\nanchor \"com.apple/*\"\n"
        ));
        let conf = "anchor \"com.apple/*\"";
        let augmented = pf_main_rules_with_anchor(conf);
        assert!(augmented.ends_with("anchor \"ordonnanz\"\n"));
        assert_eq!(pf_main_rules_with_anchor(&augmented), augmented);
    }

    #[test]
    fn platform_bring_up_and_tear_down_issue_commands_and_record_state() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
            services: "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\n",
        };
        let mut platform = MacosPlatform::with_runner(runner);
        platform.set_interface("utun7");
        platform.set_physical_interface("en0");
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        ordonnanz_client_core::platform::bring_up(&mut platform, &plan).expect("bring up");
        let state = platform.state();
        assert!(state.drop_rule);
        assert_eq!(state.routed_families, vec![Family::V4]);
        assert_eq!(state.blocked_families, vec![Family::V6]);
        assert_eq!(state.permits, vec![plan.server]);

        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded[0].program, "pfctl");
        assert!(recorded.iter().any(|call| call.program == "route"
            && call.args == default_route_args("add", Family::V4, "utun7")));
        assert!(
            recorded
                .iter()
                .any(|call| call.program == "route" && call.args == blackhole_route_args("add"))
        );
    }

    #[test]
    fn utun_device_from_fd_round_trips_packets_with_one_family_header() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (device_side, mut peer) = UnixStream::pair().expect("pair");
        let mut device =
            UtunDevice::from_fd(OwnedFd::from(device_side), "utun-test".to_string(), 1500);
        peer.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("peer timeout");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let payload = vec![0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00];
        runtime
            .block_on(device.write_packet(&payload))
            .expect("write packet");
        let mut frame = [0_u8; 64];
        let read = peer.read(&mut frame).expect("peer read");
        assert_eq!(&frame[..4], &utun_family_header(4).expect("header"));
        assert_eq!(&frame[4..read], payload.as_slice());

        let mut outgoing = Vec::from(utun_family_header(6).expect("v6 header"));
        outgoing.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        peer.write_all(&outgoing).expect("peer write");
        let mut buffer = [0_u8; 64];
        let read = runtime
            .block_on(device.read_packet(&mut buffer))
            .expect("read packet");
        assert_eq!(&buffer[..read], &[0x60, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn non_port_53_capture_is_refused_and_missing_interface_fails_closed() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = MacosPlatform::with_runner(RecordingRunner {
            calls,
            services: "header\nWi-Fi\n",
        });
        assert!(matches!(
            platform.install_drop_rule(),
            Err(PlatformError::Refused(_))
        ));
        platform.set_interface("utun7");
        assert!(matches!(
            platform.install_dns_capture(&[853]),
            Err(PlatformError::Refused(_))
        ));
    }

    #[test]
    #[ignore = "requires root and the macOS utun kernel control; run with sudo on macOS"]
    fn privileged_utun_create_opens_and_closes_an_interface() {
        let network = MacosNetwork::new();
        let device = UtunDevice::create(1420, &network).expect("root can create utun");
        assert!(device.name().starts_with("utun"), "{}", device.name());
        assert_eq!(device.mtu(), 1420);
        drop(device);
    }

    struct ProxyRunner {
        calls: Arc<Mutex<Vec<CommandCall>>>,
        fail_flag: Option<&'static str>,
    }

    impl CommandRunner for ProxyRunner {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
            self.calls.lock().expect("lock").push(CommandCall {
                program: program.to_string(),
                args: args.to_vec(),
                stdin: stdin.map(str::to_string),
            });
            if self
                .fail_flag
                .is_some_and(|flag| args.first().map(String::as_str) == Some(flag))
            {
                return Err(io::Error::other("injected networksetup failure"));
            }
            match args.first().map(String::as_str) {
                Some("-listallnetworkservices") => {
                    Ok("An asterisk (*) denotes disabled service.\nWi-Fi\n".to_string())
                }
                Some("-getwebproxy") => Ok(
                    "Enabled: Yes\nServer: 10.0.0.1\nPort: 3128\nAuthenticated Proxy Enabled: 0\n"
                        .to_string(),
                ),
                Some("-getsecurewebproxy") | Some("-getsocksfirewallproxy") => Ok(
                    "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n".to_string(),
                ),
                _ => Ok(String::new()),
            }
        }
    }

    #[test]
    fn system_proxy_snapshots_applies_and_restores_networksetup_commands() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let proxy = MacosSystemProxy::with_runner(ProxyRunner {
            calls: Arc::clone(&calls),
            fail_flag: None,
        });
        proxy.enable("127.0.0.1", 2080).expect("enable");
        assert!(proxy.is_enabled());
        {
            let calls = calls.lock().expect("lock");
            assert!(calls.iter().any(|call| call.args
                == vec![
                    "-setwebproxy".to_string(),
                    "Wi-Fi".to_string(),
                    "127.0.0.1".to_string(),
                    "2080".to_string()
                ]));
            assert!(calls.iter().any(|call| call.args
                == vec![
                    "-setsecurewebproxystate".to_string(),
                    "Wi-Fi".to_string(),
                    "on".to_string()
                ]));
            assert!(calls.iter().any(|call| call.args
                == vec![
                    "-setsocksfirewallproxy".to_string(),
                    "Wi-Fi".to_string(),
                    "127.0.0.1".to_string(),
                    "2080".to_string()
                ]));
        }
        calls.lock().expect("lock").clear();
        proxy.disable().expect("disable");
        assert!(!proxy.is_enabled());
        let calls = calls.lock().expect("lock");
        assert!(calls.iter().any(|call| call.args
            == vec![
                "-setwebproxy".to_string(),
                "Wi-Fi".to_string(),
                "10.0.0.1".to_string(),
                "3128".to_string()
            ]));
        assert!(calls.iter().any(|call| call.args
            == vec![
                "-setsecurewebproxystate".to_string(),
                "Wi-Fi".to_string(),
                "off".to_string()
            ]));
        assert!(calls.iter().any(|call| call.args
            == vec![
                "-setsocksfirewallproxystate".to_string(),
                "Wi-Fi".to_string(),
                "off".to_string()
            ]));
    }

    #[test]
    fn clear_matching_disables_only_stale_proxy_endpoints() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let proxy = MacosSystemProxy::with_runner(ProxyRunner {
            calls: Arc::clone(&calls),
            fail_flag: None,
        });
        assert!(proxy.clear_matching("10.0.0.1", 3128).expect("clear stale"));
        {
            let calls = calls.lock().expect("lock");
            assert!(calls.iter().any(|call| call.args
                == vec![
                    "-setwebproxystate".to_string(),
                    "Wi-Fi".to_string(),
                    "off".to_string()
                ]));
            assert!(
                !calls
                    .iter()
                    .any(
                        |call| call.args.first().map(String::as_str) == Some("-setwebproxystate")
                            && call.args.get(2).map(String::as_str) != Some("off")
                    )
            );
        }
        calls.lock().expect("lock").clear();
        assert!(!proxy.clear_matching("127.0.0.1", 2090).expect("no match"));
        assert!(
            !calls
                .lock()
                .expect("lock")
                .iter()
                .any(|call| call.args.first().map(String::as_str) == Some("-setwebproxystate"))
        );
    }

    #[test]
    fn system_proxy_rolls_back_when_applying_a_service_fails() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let proxy = MacosSystemProxy::with_runner(ProxyRunner {
            calls: Arc::clone(&calls),
            fail_flag: Some("-setsecurewebproxystate"),
        });
        assert!(proxy.enable("127.0.0.1", 2080).is_err());
        assert!(!proxy.is_enabled());
        let calls = calls.lock().expect("lock");
        assert!(calls.iter().any(|call| call.args
            == vec![
                "-setwebproxy".to_string(),
                "Wi-Fi".to_string(),
                "10.0.0.1".to_string(),
                "3128".to_string()
            ]));
    }
}
