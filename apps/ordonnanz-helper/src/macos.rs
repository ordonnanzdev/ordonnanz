//! The macOS helper loop: creates a utun interface, installs routes, PF guard and DNS
//! forwarding from a 127.0.0.1 loopback socket, and restores all state on teardown or
//! connection loss. The socket is owner-only for the invoking user; the process itself must
//! run as root via the desktop host's one-time administrator authorization.

use std::collections::{BTreeSet, HashSet};
use std::ffi::CString;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::platform::Platform;
use ordonnanz_client_core::tun::TunDevice;
use ordonnanz_ipc::{
    IpcError, MAX_MESSAGE_BYTES, RejectReason, Reply, Request, Response, decode, encode_reply,
};
use ordonnanz_platform::helper_client;
use ordonnanz_platform::macos::{
    DefaultRoute, MacosPlatform, UtunDevice, clear_pf_anchor, default_route_snapshot,
};

const MAX_DIRECT_PERMITS: usize = 512;

/// Run the macOS helper until the socket is removed or the process is stopped.
///
/// # Errors
///
/// Returns an error when the socket cannot be prepared/secured or a client stream fails.
pub fn run(socket_path: &str, allowed_uid: u32) -> Result<()> {
    if let Some(parent) = Path::new(socket_path).parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    match std::fs::symlink_metadata(socket_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                bail!("refusing to replace non-socket path {socket_path}");
            }
            std::fs::remove_file(socket_path)
                .with_context(|| format!("cannot remove stale {socket_path}"))?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {socket_path}"));
        }
    }
    // SAFETY: umask has no preconditions and only affects this helper process.
    unsafe {
        libc::umask(0o177);
    }
    let mut state = State::default();
    state.platform.reserve_dns_capture()?;
    let listener =
        UnixListener::bind(socket_path).with_context(|| format!("cannot bind {socket_path}"))?;
    let socket_c = CString::new(socket_path)
        .map_err(|_| anyhow::anyhow!("socket path contains a NUL byte"))?;
    // SAFETY: socket_c is a valid NUL-terminated path; ownership is changed to the invoking
    // user so that user's daemon can connect while other users cannot.
    let chown_result = unsafe { libc::chown(socket_c.as_ptr(), allowed_uid as libc::uid_t, 0) };
    if chown_result != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot set ownership on {socket_path}"));
    }
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot restrict {socket_path}"))?;
    eprintln!("ordonnanz-helper: listening on {socket_path}");
    let rules = std::process::Command::new("/sbin/pfctl")
        .args(["-a", "ordonnanz", "-sr"])
        .output()
        .context("cannot read the host packet filter")?;
    if rules.status.success()
        && String::from_utf8_lossy(&rules.stdout).contains("label \"ordonnanz-kill-switch\"")
    {
        state.kill_switch = true;
        state.platform.configure_persistent_kill_switch(true);
        state.platform.hold_profile_switch()?;
    } else {
        let _ = clear_pf_anchor();
    }
    state.platform.release_dns_capture_reservation();
    loop {
        if state.cleanup_pending {
            let _ = state.cleanup();
        }
        listener.set_nonblocking(state.cleanup_pending)?;
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("accepting a connection"),
        };
        stream.set_nonblocking(false)?;
        let Some(uid) = peer_uid(&stream) else {
            let _ = send_denial(&mut stream, "cannot read peer credentials");
            continue;
        };
        if uid != allowed_uid {
            let _ = send_denial(
                &mut stream,
                &format!("peer uid {uid} is not the authorized user"),
            );
            continue;
        }
        state.peer_uid = uid;
        if let Err(error) = state.serve(&mut stream) {
            eprintln!("ordonnanz-helper: session ended with an error: {error}");
        }
    }
}

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: getpeereid fills the two provided credentials values for the socket.
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    (result == 0).then_some(uid as u32)
}

fn send_denial(stream: &mut UnixStream, detail: &str) -> Result<()> {
    let reply = Reply::new(
        0,
        Response::Rejected {
            reason: RejectReason::PermissionDenied {
                detail: detail.to_string(),
            },
        },
    );
    let encoded = encode_reply(&reply)?;
    helper_client::send_reply(stream, &encoded, None)?;
    Ok(())
}

struct DnsForwarder {
    stop: Arc<AtomicBool>,
    udp: JoinHandle<()>,
    tcp: JoinHandle<()>,
    udp_replies: Arc<Mutex<Option<UdpSocket>>>,
}

impl DnsForwarder {
    fn start(listen_port: u16, redirect_port: u16) -> io::Result<Self> {
        let target = SocketAddr::from(([127, 0, 0, 1], redirect_port));
        let listen = SocketAddr::from(([127, 0, 0, 1], listen_port));
        let tcp = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        // A previous connection may still be closing. The listening socket remains exclusive.
        tcp.set_reuse_address(true)?;
        tcp.bind(&listen.into())?;
        tcp.listen(128)?;
        let tcp_listener: TcpListener = tcp.into();
        let udp_socket = UdpSocket::bind(tcp_listener.local_addr()?)?;
        udp_socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        tcp_listener.set_nonblocking(true)?;
        let udp_replies = Arc::new(Mutex::new(Some(udp_socket.try_clone()?)));
        let stop = Arc::new(AtomicBool::new(false));

        let udp_stop = Arc::clone(&stop);
        let replies = Arc::clone(&udp_replies);
        let udp = thread::Builder::new()
            .name("ordonnanz-dns-udp".to_string())
            .spawn(move || {
                while !udp_stop.load(Ordering::SeqCst) {
                    let mut query = [0_u8; 4096];
                    match udp_socket.recv_from(&mut query) {
                        Ok((length, client)) => {
                            let query = query[..length].to_vec();
                            let replies = Arc::clone(&replies);
                            let stop = Arc::clone(&udp_stop);
                            let _ = thread::Builder::new()
                                .name("ordonnanz-dns-udp-query".to_string())
                                .spawn(move || {
                                    if stop.load(Ordering::SeqCst) {
                                        return;
                                    }
                                    let Ok(upstream) = UdpSocket::bind(("127.0.0.1", 0)) else {
                                        return;
                                    };
                                    let _ = upstream.set_read_timeout(Some(Duration::from_secs(8)));
                                    if upstream.send_to(&query, target).is_ok() {
                                        let mut reply = [0_u8; 4096];
                                        if let Ok((reply_len, _)) = upstream.recv_from(&mut reply)
                                            && let Ok(shared) = replies.lock()
                                            && let Some(socket) = shared.as_ref()
                                        {
                                            let _ = socket.send_to(&reply[..reply_len], client);
                                        }
                                    }
                                });
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                ErrorKind::WouldBlock | ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|error| io::Error::other(error.to_string()))?;

        let tcp_stop = Arc::clone(&stop);
        let tcp = thread::Builder::new()
            .name("ordonnanz-dns-tcp".to_string())
            .spawn(move || {
                while !tcp_stop.load(Ordering::SeqCst) {
                    match tcp_listener.accept() {
                        Ok((stream, _)) => {
                            let _ = thread::Builder::new()
                                .name("ordonnanz-dns-tcp-query".to_string())
                                .spawn(move || handle_tcp_dns(stream, target));
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => break,
                    }
                }
            });
        match tcp {
            Ok(tcp) => Ok(Self {
                stop,
                udp,
                tcp,
                udp_replies,
            }),
            Err(error) => {
                stop.store(true, Ordering::SeqCst);
                let _ = udp.join();
                if let Ok(mut shared) = udp_replies.lock() {
                    shared.take();
                }
                Err(error)
            }
        }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut shared) = self.udp_replies.lock() {
            shared.take();
        }
        let _ = self.udp.join();
        let _ = self.tcp.join();
    }
}

fn handle_tcp_dns(mut client: TcpStream, target: SocketAddr) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    loop {
        let mut length = [0_u8; 2];
        if client.read_exact(&mut length).is_err() {
            return;
        }
        let size = usize::from(u16::from_be_bytes(length));
        if size == 0 || size > 4096 {
            return;
        }
        let mut query = vec![0_u8; size];
        if client.read_exact(&mut query).is_err() {
            return;
        }
        let Ok(mut upstream) = TcpStream::connect_timeout(&target, Duration::from_secs(5)) else {
            return;
        };
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(8)));
        let _ = upstream.set_write_timeout(Some(Duration::from_secs(8)));
        let mut request = Vec::with_capacity(2 + size);
        request.extend_from_slice(&length);
        request.extend_from_slice(&query);
        if upstream.write_all(&request).is_err() {
            return;
        }
        let mut reply_length = [0_u8; 2];
        if upstream.read_exact(&mut reply_length).is_err() {
            return;
        }
        let reply_size = usize::from(u16::from_be_bytes(reply_length));
        if reply_size == 0 || reply_size > 4096 {
            return;
        }
        let mut reply = vec![0_u8; reply_size];
        if upstream.read_exact(&mut reply).is_err() {
            return;
        }
        if client
            .write_all(&reply_length)
            .and_then(|()| client.write_all(&reply))
            .is_err()
        {
            return;
        }
    }
}

struct State {
    snapshot: u64,
    peer_uid: u32,
    profile_switch_guard: bool,
    kill_switch: bool,
    deferred_direct: HashSet<IpAddr>,
    platform: MacosPlatform,
    tun: Option<UtunDevice>,
    interface: Option<String>,
    address: Option<String>,
    routes_installed: bool,
    dns_forwarder: Option<DnsForwarder>,
    physical_interface: Option<String>,
    physical_gateway: Option<IpAddr>,
    permit_servers: Vec<SocketAddr>,
    direct_permits: HashSet<IpAddr>,
    scoped_default_installed: bool,
    reconcile_pending: bool,
    last_reconcile_error: Option<String>,
    reapply_dns_pending: bool,
    cleanup_pending: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            snapshot: 0,
            peer_uid: 0,
            profile_switch_guard: false,
            kill_switch: false,
            deferred_direct: HashSet::new(),
            platform: MacosPlatform::new(),
            tun: None,
            interface: None,
            address: None,
            routes_installed: false,
            dns_forwarder: None,
            physical_interface: None,
            physical_gateway: None,
            permit_servers: Vec::new(),
            direct_permits: HashSet::new(),
            scoped_default_installed: false,
            reconcile_pending: false,
            last_reconcile_error: None,
            reapply_dns_pending: false,
            cleanup_pending: false,
        }
    }
}

enum FrameRead {
    Frame(Vec<u8>),
    Tick,
    Closed,
}

impl State {
    fn serve(&mut self, stream: &mut UnixStream) -> Result<()> {
        // Each connection is a fresh daemon session whose snapshot sequence restarts.
        self.snapshot = 0;
        let mut received_request = false;
        let result = (|| {
            loop {
                match read_frame_or_tick(stream, Duration::from_millis(1000))? {
                    FrameRead::Frame(body) => {
                        received_request = true;
                        let (response, descriptor) = self.handle(&body);
                        let encoded = encode_reply(&Reply::new(self.snapshot, response))?;
                        helper_client::send_reply(stream, &encoded, descriptor)?;
                    }
                    FrameRead::Tick if self.cleanup_pending => {
                        let _ = self.cleanup();
                    }
                    FrameRead::Tick => self.reconcile_network_change(),
                    FrameRead::Closed => return Ok(()),
                }
            }
        })();
        // The desktop socket readiness check sends no requests. For an actual session,
        // restore DNS on both a normal disconnect and a broken socket.
        if received_request {
            if let Err(error) = self.cleanup() {
                eprintln!("ordonnanz-helper: session cleanup will be retried: {error}");
            }
        }
        result
    }

    fn reconcile_network_change(&mut self) {
        if self.interface.is_none() {
            return;
        }
        if self.permit_servers.is_empty() {
            return;
        }
        let current = default_route_snapshot().unwrap_or_default();
        let route_changed = current.interface != self.physical_interface
            || current.gateway != self.physical_gateway;
        let server_missing = current.interface.is_some()
            && self
                .permit_servers
                .iter()
                .any(|server| !self.platform.state().permits.contains(server));
        if !route_changed && !self.reconcile_pending && !server_missing && !self.reapply_dns_pending
        {
            return;
        }
        if route_changed {
            let previous = DefaultRoute {
                interface: self.physical_interface.clone(),
                gateway: self.physical_gateway,
            };
            eprintln!(
                "ordonnanz-helper: network changed ({} -> {}); reconciling permits",
                previous.summary(),
                current.summary()
            );
            self.remove_all_permits();
            self.remove_scoped_default();
            self.physical_interface = current.interface.clone();
            self.physical_gateway = current.gateway;
            self.install_scoped_default();
            self.reconcile_pending = true;
            self.reapply_dns_pending = true;
        }
        if let Some(interface) = current.interface.clone() {
            self.platform.set_physical_interface(&interface);
            self.platform.set_physical_gateway(current.gateway);
            let mut error: Option<String> = None;
            if let Err(failure) = self
                .platform
                .install_transport_permits(&self.permit_servers)
            {
                error = Some(format!("server permits after network change: {failure}"));
            }
            if error.is_none() {
                for ip in self.direct_permits.iter().copied().collect::<Vec<_>>() {
                    if let Err(failure) = self.platform.allow_direct_destination(ip) {
                        error = Some(format!("direct permit {ip}: {failure}"));
                        break;
                    }
                }
            }
            if error.is_none()
                && self.reapply_dns_pending
                && self.platform.state().dns_capture.contains(&53)
            {
                error = self
                    .platform
                    .install_dns_capture(&[53])
                    .err()
                    .map(|failure| format!("DNS settings after network change: {failure}"));
            }
            match error {
                None => {
                    self.reconcile_pending = false;
                    self.last_reconcile_error = None;
                    if self.reapply_dns_pending {
                        self.reapply_dns_pending = false;
                        let _ = std::process::Command::new("/usr/bin/dscacheutil")
                            .arg("-flushcache")
                            .status();
                    }
                }
                Some(message) => {
                    if self.last_reconcile_error.as_deref() != Some(message.as_str()) {
                        eprintln!(
                            "ordonnanz-helper: cannot reconcile permits after network change: {message}"
                        );
                        self.last_reconcile_error = Some(message);
                    }
                    self.reconcile_pending = true;
                }
            }
        } else {
            self.remove_all_permits();
            self.reconcile_pending = false;
            if self.last_reconcile_error.as_deref() != Some("no default route") {
                eprintln!("ordonnanz-helper: no default route; keeping fail-closed block active");
                self.last_reconcile_error = Some("no default route".to_string());
            }
        }
    }

    fn install_scoped_default(&mut self) {
        let (Some(interface), Some(gateway)) =
            (self.physical_interface.clone(), self.physical_gateway)
        else {
            self.scoped_default_installed = false;
            return;
        };
        match self
            .platform
            .add_scoped_default_route(&interface, Some(gateway))
        {
            Ok(()) => self.scoped_default_installed = true,
            Err(error) => {
                self.scoped_default_installed = false;
                eprintln!(
                    "ordonnanz-helper: cannot install scoped physical default route: {error}"
                );
            }
        }
    }

    fn remove_scoped_default(&mut self) {
        if self.scoped_default_installed
            && let (Some(interface), Some(gateway)) =
                (self.physical_interface.clone(), self.physical_gateway)
        {
            self.platform
                .remove_scoped_default_route(&interface, Some(gateway));
        }
        self.scoped_default_installed = false;
    }

    fn remove_all_permits(&mut self) {
        loop {
            if self.platform.state().permits.is_empty() {
                break;
            }
            let _ = self.platform.remove_permit();
        }
    }

    fn allow_direct(&mut self, destination: SocketAddr) -> Response {
        if self.interface.is_none() {
            return invalid("AllowDirect needs an open tunnel".to_string());
        }
        let ip = destination.ip();
        if self.kill_switch {
            return invalid("the kill switch blocks direct traffic".into());
        }
        if self.profile_switch_guard {
            if self.deferred_direct.len() >= MAX_DIRECT_PERMITS
                && !self.deferred_direct.contains(&ip)
            {
                return invalid("direct permit limit reached".to_string());
            }
            self.deferred_direct.insert(ip);
            return Response::Ok;
        }
        if self.direct_permits.contains(&ip) {
            return Response::Ok;
        }
        if self.direct_permits.len() >= MAX_DIRECT_PERMITS {
            return invalid("direct permit limit reached".to_string());
        }
        match self.platform.allow_direct_destination(ip) {
            Ok(()) => {
                self.direct_permits.insert(ip);
                Response::Ok
            }
            Err(error) => invalid(format!("direct permit {ip}: {error}")),
        }
    }

    fn handle(&mut self, body: &[u8]) -> (Response, Option<RawFd>) {
        match decode(body, self.snapshot) {
            Ok(envelope) => {
                self.snapshot = envelope.snapshot;
                self.apply(envelope.request)
            }
            Err(IpcError::StaleSnapshot { offered, current }) => (
                Response::Rejected {
                    reason: RejectReason::StaleSnapshot { offered, current },
                },
                None,
            ),
            Err(IpcError::UnknownVersion { offered }) => (
                Response::Rejected {
                    reason: RejectReason::UnknownVersion { version: offered },
                },
                None,
            ),
            Err(error) => (
                Response::Rejected {
                    reason: RejectReason::Invalid {
                        detail: error.to_string(),
                    },
                },
                None,
            ),
        }
    }

    fn apply(&mut self, request: Request) -> (Response, Option<RawFd>) {
        if self.cleanup_pending && !matches!(request, Request::Shutdown | Request::OpenTun { .. }) {
            return (
                invalid("previous tunnel cleanup is still pending".into()),
                None,
            );
        }
        match request {
            Request::OpenTun { mtu, .. } => {
                if let Err(error) = self.cleanup() {
                    return (invalid(format!("previous session cleanup: {error}")), None);
                }
                if let Err(error) = self.platform.reserve_dns_capture() {
                    return (invalid(error.to_string()), None);
                }
                let created = UtunDevice::create(mtu, self.platform.network());
                match created {
                    Ok(tun) => {
                        let name = tun.name().to_string();
                        let actual_mtu = tun.mtu() as u16;
                        let descriptor = tun.raw_fd();
                        self.platform
                            .configure_persistent_kill_switch(self.kill_switch);
                        if self.profile_switch_guard {
                            self.platform.defer_profile_switch_direct();
                        }
                        self.platform.set_interface(&name);
                        let route = default_route_snapshot().unwrap_or_default();
                        if let Some(interface) = route.interface.clone() {
                            self.platform.set_physical_interface(&interface);
                        }
                        if let Some(gateway) = route.gateway {
                            self.platform.set_physical_gateway(Some(gateway));
                        }
                        self.physical_interface = route.interface;
                        self.physical_gateway = route.gateway;
                        self.interface = Some(name.clone());
                        self.tun = Some(tun);
                        self.install_scoped_default();
                        (
                            Response::Tun(ordonnanz_ipc::TunInfo {
                                name,
                                mtu: actual_mtu,
                            }),
                            Some(descriptor),
                        )
                    }
                    Err(error) => (invalid(format!("cannot create utun: {error}")), None),
                }
            }
            Request::SetAddress { cidr } => (self.set_address(&cidr), None),
            Request::ApplyFirewall { rules, .. } => (self.apply_firewall(&rules), None),
            Request::ApplyRoutes { .. } => (self.apply_routes(), None),
            Request::ApplyBypass { .. } => (
                invalid("OS prefix bypass is only supported by the Windows helper".to_string()),
                None,
            ),
            Request::HoldKillSwitch { bootstrap_dns }
                if bootstrap_dns.is_empty() && self.interface.is_none() =>
            {
                let was_enabled = self.kill_switch;
                self.platform.configure_persistent_kill_switch(true);
                let result = self.platform.hold_profile_switch().and_then(|()| {
                    self.kill_switch = true;
                    if was_enabled {
                        Ok(())
                    } else {
                        self.platform.close_existing_connections()
                    }
                });
                (
                    match result {
                        Ok(()) => Response::Ok,
                        Err(error) => {
                            if !was_enabled
                                && !self.profile_switch_guard
                                && clear_pf_anchor().is_ok()
                            {
                                self.kill_switch = false;
                                self.platform = MacosPlatform::new();
                            }
                            invalid(format!("kill switch: {error}"))
                        }
                    },
                    None,
                )
            }
            Request::ReleaseKillSwitch if self.interface.is_none() => {
                let response = match clear_pf_anchor() {
                    Ok(()) => {
                        self.kill_switch = false;
                        self.profile_switch_guard = false;
                        self.platform = MacosPlatform::new();
                        Response::Ok
                    }
                    Err(error) => invalid(format!("kill switch: {error}")),
                };
                (response, None)
            }
            Request::ArmKillSwitch { .. }
            | Request::HoldKillSwitch { .. }
            | Request::ReleaseKillSwitch => (
                invalid("unsupported macOS kill switch request".to_owned()),
                None,
            ),
            Request::SetStrictRoute { .. } => (
                invalid("strict route is only supported by the Windows helper".to_string()),
                None,
            ),
            Request::AllowDirect { destination } => (self.allow_direct(destination), None),
            Request::SetTestSocketPermit {
                source_port,
                destination,
                udp,
                enabled,
            } => {
                if self.kill_switch && self.interface.is_none() && udp && destination.port() == 53 {
                    if let Ok(route) = default_route_snapshot() {
                        if let Some(interface) = route.interface {
                            self.platform.set_physical_interface(&interface);
                        }
                    }
                }
                let response = match self.platform.set_test_socket_permit(
                    self.peer_uid,
                    source_port,
                    destination,
                    udp,
                    enabled,
                ) {
                    Ok(()) if self.kill_switch && !enabled => {
                        match self
                            .platform
                            .close_profile_switch_states([destination.ip()])
                        {
                            Ok(()) => Response::Ok,
                            Err(error) => {
                                invalid(format!("cannot remove DNS bootstrap state: {error}"))
                            }
                        }
                    }
                    Ok(()) => Response::Ok,
                    Err(error) => invalid(format!("test socket firewall permit: {error}")),
                };
                (response, None)
            }
            Request::RevokeDirect { .. } => (
                invalid(
                    "direct permit revocation is only supported by the Windows helper".to_string(),
                ),
                None,
            ),
            Request::Reconcile { .. } => (self.reconcile_routes(), None),
            Request::Ping => (Response::Ok, None),
            Request::SetProfileSwitchGuard { enabled } => {
                let result = if enabled {
                    // Record a successful hold before cleaning existing states. Any later
                    // error must retain the block until explicit Disconnect.
                    self.platform
                        .hold_profile_switch()
                        .and_then(|()| {
                            self.profile_switch_guard = true;
                            self.platform
                                .close_profile_switch_states(self.direct_permits.iter().copied())
                        })
                        .map_err(|error| error.to_string())
                } else if self.kill_switch {
                    Ok(())
                } else if self.interface.is_none() {
                    clear_pf_anchor().map_err(|error| error.to_string())
                } else {
                    let destinations: Vec<_> = self.deferred_direct.iter().copied().collect();
                    self.platform
                        .finish_profile_switch_direct(&destinations)
                        .map_err(|error| error.to_string())
                };
                let response = match result {
                    Ok(()) => {
                        self.profile_switch_guard = enabled;
                        if !enabled {
                            self.direct_permits.extend(self.deferred_direct.drain());
                        }
                        Response::Ok
                    }
                    Err(error) => invalid(format!("profile switch firewall: {error}")),
                };
                (response, None)
            }
            Request::SetDnsCapture {
                enabled,
                redirect_port,
            } => (self.set_dns_capture(enabled, redirect_port), None),
            Request::MarkSocket { .. } => (
                invalid("socket marks are only supported by the Linux helper".to_string()),
                None,
            ),
            Request::SuspendNetworkManagerConnectivityCheck { .. } => (
                invalid(
                    "NetworkManager connectivity control is only supported by the Linux helper"
                        .to_string(),
                ),
                None,
            ),
            Request::Shutdown => {
                let response = match self.cleanup() {
                    Ok(()) => Response::Ok,
                    Err(error) => invalid(format!("session cleanup: {error}")),
                };
                (response, None)
            }
        }
    }

    fn set_address(&mut self, cidr: &str) -> Response {
        let Some(interface) = self.interface.clone() else {
            return invalid("SetAddress needs an open tunnel".to_string());
        };
        match self.platform.network().set_address(&interface, cidr) {
            Ok(()) => {
                self.address = Some(cidr.to_string());
                Response::Ok
            }
            Err(error) => invalid(format!("address {cidr}: {error}")),
        }
    }

    fn apply_firewall(&mut self, rules: &[String]) -> Response {
        let direct_only = rules.is_empty();
        let servers = if direct_only {
            // Optimizer-only mode installs the fail-closed drop rule without a VPN
            // transport permit and allows direct sockets on the physical interface.
            Vec::new()
        } else {
            let Some(servers) = parse_permit_servers(rules) else {
                return invalid("firewall request needs valid transport permits".to_string());
            };
            servers
        };
        self.platform.set_allow_all_direct(direct_only);
        if !self.permit_servers.is_empty() && self.permit_servers != servers {
            return invalid(
                "changing the transport permit set requires a new tunnel session".to_string(),
            );
        }
        if let Err(error) = self.platform.install_drop_rule() {
            return invalid(format!("PF drop rule: {error}"));
        }
        if let Err(error) = self.platform.install_transport_permits(&servers) {
            return invalid(format!("transport permits: {error}"));
        }
        self.permit_servers = servers;
        self.reconcile_pending = false;
        self.last_reconcile_error = None;
        Response::Ok
    }

    fn apply_routes(&mut self) -> Response {
        let Some(interface) = self.interface.clone() else {
            return invalid("ApplyRoutes needs an open tunnel".to_string());
        };
        self.routes_installed = true;
        match self.platform.network().add_split_default_routes(&interface) {
            Ok(()) => Response::Ok,
            Err(error) => invalid(format!("routes: {error}")),
        }
    }

    fn reconcile_routes(&mut self) -> Response {
        if let Some(interface) = self.interface.clone() {
            self.platform
                .network()
                .remove_split_default_routes(&interface);
        }
        self.routes_installed = false;
        self.apply_routes()
    }

    fn set_dns_capture(&mut self, enabled: bool, redirect_port: Option<u16>) -> Response {
        if !enabled {
            if let Err(error) = self.platform.restore_dns_capture() {
                return invalid(error.to_string());
            }
            if let Some(forwarder) = self.dns_forwarder.take() {
                forwarder.stop();
            }
            return Response::Ok;
        }
        if let Some(port) = redirect_port {
            if let Some(forwarder) = self.dns_forwarder.take() {
                forwarder.stop();
            }
            match DnsForwarder::start(53, port) {
                Ok(forwarder) => self.dns_forwarder = Some(forwarder),
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    return invalid("DNS forwarder: loopback port 53 is already in use. Stop the other local DNS service or disconnect the other VPN before reconnecting.".to_string());
                }
                Err(error) => return invalid(format!("DNS forwarder: {error}")),
            }
        }
        if let Err(error) = self.platform.install_dns_capture(&[53]) {
            return invalid(error.to_string());
        }
        Response::Ok
    }

    fn cleanup(&mut self) -> Result<()> {
        let result = self.try_cleanup();
        self.cleanup_pending = result.is_err();
        result
    }

    fn try_cleanup(&mut self) -> Result<()> {
        let keep_guard = self.profile_switch_guard || self.kill_switch;
        if self.kill_switch && self.interface.is_none() {
            self.platform.restore_dns_capture()?;
            self.platform.clear_kill_switch_bootstrap()?;
            self.platform.release_dns_capture_reservation();
            return Ok(());
        }
        if keep_guard && self.interface.is_some() {
            self.platform
                .configure_persistent_kill_switch(self.kill_switch);
            self.platform.hold_profile_switch()?;
        }

        // Keep the forwarder and the saved DNS configuration until restoration succeeds.
        // A subsequent Shutdown or OpenTun can retry a failed preferences transaction.
        self.platform.restore_dns_capture()?;
        if let Some(forwarder) = self.dns_forwarder.take() {
            forwarder.stop();
        }
        if self.routes_installed
            && let Some(interface) = self.interface.clone()
        {
            self.platform
                .network()
                .remove_split_default_routes(&interface);
        }
        self.routes_installed = false;
        if self.interface.is_some() {
            self.platform.remove_routes()?;
            self.platform.revoke_transport_permits()?;
            self.remove_scoped_default();
            if !keep_guard {
                clear_pf_anchor()?;
            }
        }
        self.tun = None;
        self.interface = None;
        self.address = None;
        self.physical_interface = None;
        self.physical_gateway = None;
        self.permit_servers.clear();
        self.direct_permits.clear();
        self.deferred_direct.clear();
        self.scoped_default_installed = false;
        self.reconcile_pending = false;
        self.last_reconcile_error = None;
        self.reapply_dns_pending = false;
        self.platform = MacosPlatform::new();
        if self.kill_switch {
            self.platform.adopt_persistent_kill_switch();
        }
        Ok(())
    }
}

fn parse_permit_servers(rules: &[String]) -> Option<Vec<SocketAddr>> {
    let mut servers = BTreeSet::new();
    for rule in rules {
        let tokens: Vec<_> = rule.split_whitespace().collect();
        let [
            family,
            "daddr",
            address,
            "tcp" | "udp",
            "dport",
            port,
            "accept",
        ] = tokens.as_slice()
        else {
            return None;
        };
        let address: IpAddr = address.parse().ok()?;
        let port = port.parse().ok()?;
        if port == 0
            || !matches!(
                (address, *family),
                (IpAddr::V4(_), "ip") | (IpAddr::V6(_), "ip6")
            )
        {
            return None;
        }
        servers.insert(SocketAddr::new(address, port));
    }
    (!servers.is_empty()).then(|| servers.into_iter().collect())
}

fn read_frame_or_tick(stream: &mut UnixStream, timeout: Duration) -> Result<FrameRead> {
    if let Err(error) = stream.set_read_timeout(Some(timeout)) {
        if matches!(error.raw_os_error(), Some(9 | 22)) {
            return Ok(FrameRead::Closed);
        }
        return Err(error.into());
    }
    let mut first = [0_u8; 1];
    loop {
        match stream.read(&mut first) {
            Ok(0) => return Ok(FrameRead::Closed),
            Ok(_) => break,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if error.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Ok(FrameRead::Tick);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::NotConnected
                        | ErrorKind::InvalidInput
                ) || matches!(error.raw_os_error(), Some(9 | 22)) =>
            {
                return Ok(FrameRead::Closed);
            }
            Err(error) => return Err(error.into()),
        }
    }
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut header = [0_u8; 4];
    header[0] = first[0];
    stream.read_exact(&mut header[1..])?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        bail!("frame of {length} bytes exceeds the message limit");
    }
    let mut body = vec![0_u8; length];
    stream.read_exact(&mut body)?;
    Ok(FrameRead::Frame(body))
}

fn invalid(detail: String) -> Response {
    Response::Rejected {
        reason: RejectReason::Invalid { detail },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_ipc::{Envelope, decode_reply, encode};

    #[test]
    fn readiness_connection_does_not_run_session_cleanup() {
        let (client, mut server) = UnixStream::pair().expect("pair");
        let mut state = State {
            profile_switch_guard: true,
            reconcile_pending: true,
            ..State::default()
        };
        drop(client);

        state.serve(&mut server).expect("serve");

        assert!(
            state.reconcile_pending,
            "empty connections must skip cleanup"
        );
    }

    #[test]
    fn interrupted_session_still_runs_cleanup() {
        let (mut client, mut server) = UnixStream::pair().expect("pair");
        let mut state = State {
            profile_switch_guard: true,
            reconcile_pending: true,
            ..State::default()
        };
        let handle = thread::spawn(move || {
            assert!(state.serve(&mut server).is_err());
            state
        });
        helper_client::request(
            &mut client,
            &Envelope::new(
                1,
                Request::SetAddress {
                    cidr: "192.0.2.1/24".to_string(),
                },
            ),
        )
        .expect("first request");
        client.write_all(&[0]).expect("partial frame");
        drop(client);

        assert!(!handle.join().expect("join").reconcile_pending);
    }

    #[test]
    fn pending_cleanup_blocks_network_mutations_until_shutdown_is_confirmed() {
        let mut state = State {
            cleanup_pending: true,
            profile_switch_guard: true,
            ..State::default()
        };
        let (response, _) = state.apply(Request::SetAddress {
            cidr: "192.0.2.1/24".into(),
        });
        assert_eq!(
            response,
            invalid("previous tunnel cleanup is still pending".into())
        );
        assert!(state.cleanup_pending);

        assert_eq!(state.apply(Request::Shutdown).0, Response::Ok);
        assert!(!state.cleanup_pending);
    }

    #[test]
    fn dns_listener_rebinds_while_old_queries_are_waiting() {
        let tcp_upstream = TcpListener::bind(("127.0.0.1", 0)).expect("TCP upstream");
        let target = tcp_upstream.local_addr().expect("target");
        let udp_upstream = UdpSocket::bind(target).expect("UDP upstream");
        udp_upstream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("UDP timeout");
        let forwarder = DnsForwarder::start(0, target.port()).expect("forwarder");
        let listen = forwarder
            .udp_replies
            .lock()
            .expect("reply socket guard")
            .as_ref()
            .expect("reply socket")
            .local_addr()
            .expect("listen address");
        let udp_client = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP client");
        udp_client.send_to(b"query", listen).expect("send UDP");
        udp_upstream
            .recv_from(&mut [0; 8])
            .expect("query in flight");

        let mut tcp_client = TcpStream::connect(listen).expect("TCP client");
        tcp_client.write_all(b"\0\x01q").expect("send TCP");
        let (mut pending_tcp, _) = tcp_upstream.accept().expect("pending TCP query");
        pending_tcp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("TCP timeout");
        pending_tcp
            .read_exact(&mut [0; 3])
            .expect("TCP query in flight");

        forwarder.stop();
        let next = DnsForwarder::start(listen.port(), target.port()).expect("immediate rebind");
        next.stop();
    }

    #[test]
    fn a_new_connection_resets_the_snapshot_counter() {
        let (mut client, mut server) = UnixStream::pair().expect("pair");
        let mut state = State {
            snapshot: 7,
            profile_switch_guard: true,
            reconcile_pending: true,
            ..State::default()
        };
        let handle = thread::spawn(move || {
            state.serve(&mut server).expect("serve");
            state
        });
        let body = encode(&Envelope::new(
            2,
            Request::SetAddress {
                cidr: "10.0.0.2/24".to_string(),
            },
        ))
        .expect("encode");
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .expect("header");
        client.write_all(&body).expect("body");
        let mut header = [0_u8; 4];
        client.read_exact(&mut header).expect("reply header");
        let length = u32::from_be_bytes(header) as usize;
        let mut reply_body = vec![0_u8; length];
        client.read_exact(&mut reply_body).expect("reply body");
        let reply = decode_reply(&reply_body).expect("decode reply");
        assert!(
            matches!(
                reply.response,
                Response::Rejected {
                    reason: RejectReason::Invalid { .. }
                }
            ),
            "unexpected reply: {:?}",
            reply.response
        );
        assert_eq!(reply.snapshot, 2);
        drop(client);
        assert!(!handle.join().expect("join").reconcile_pending);
    }

    #[test]
    fn read_frame_reports_ticks_while_idle_and_frames_when_data_arrives() {
        use std::io::Write as _;
        let (mut client, mut server) = UnixStream::pair().expect("pair");
        assert!(matches!(
            read_frame_or_tick(&mut server, Duration::from_millis(20)).expect("tick"),
            FrameRead::Tick
        ));
        client
            .write_all(&[0, 0, 0, 2, 0xaa, 0xbb])
            .expect("write frame");
        match read_frame_or_tick(&mut server, Duration::from_millis(100)).expect("frame") {
            FrameRead::Frame(body) => assert_eq!(body, vec![0xaa, 0xbb]),
            _ => panic!("expected a frame"),
        }
        drop(client);
        assert!(matches!(
            read_frame_or_tick(&mut server, Duration::from_millis(100)).expect("closed"),
            FrameRead::Closed
        ));
    }

    #[test]
    fn parses_server_permit_from_firewall_rules() {
        let servers = parse_permit_servers(&[
            "ip daddr 203.0.113.9 tcp dport 443 accept".to_string(),
            "ip daddr 203.0.113.9 udp dport 443 accept".to_string(),
            "ip6 daddr 2001:db8::8 tcp dport 8443 accept".to_string(),
        ])
        .expect("permits");
        assert_eq!(
            servers,
            ["203.0.113.9:443", "[2001:db8::8]:8443"]
                .map(|value| value.parse::<SocketAddr>().expect("socket")),
        );
        assert!(parse_permit_servers(&["counter".to_string()]).is_none());
        assert!(
            parse_permit_servers(&["ip daddr 2001:db8::8 tcp dport 8443 accept".to_string()])
                .is_none()
        );
    }
}
