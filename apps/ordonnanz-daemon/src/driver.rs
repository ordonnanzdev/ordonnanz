//! The Linux bring-up loop: ask the helper, verify with the probes, tear down.
//!
//! Invariants: the daemon reports "connected" only when every leak invariant passes; any
//! failure ends with teardown and exit code 3; the TUN descriptor received from the helper
//! is owned here and dropped before the process exits; a profile is validated and mapped
//! before the helper touches the machine; transport sockets are marked before dialing so
//! the helper's policy rule keeps them on the physical path, never back through the TUN.
//! Session orchestration (runtime, DNS resolver, routed flow loop, watcher, probes and
//! teardown) is shared with macOS in [`crate::driver_session`].

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd as _, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::connector::OutboundConfig;
use ordonnanz_client_core::dns_server::{
    LocalDnsBinder, LocalResolver, ResolutionObserver, SplitDnsUpstream,
    spawn_runtime_split_resolver_with_observer,
};
use ordonnanz_client_core::outbound::OutboundError;
use ordonnanz_client_core::platform::PlatformState;
use ordonnanz_client_core::tun::TunDevice as _;
use ordonnanz_client_core::{Runtime, evaluate};
use ordonnanz_dns::{DnsError, DnsPreferences, PipelineConfig};
use ordonnanz_ipc::{Envelope, Reply, Request, Response, Route};
use ordonnanz_platform::linux::helper_client;
use ordonnanz_platform::linux::network::{
    TRANSPORT_MARK, bind_socket_to_interface, default_route_interface,
};
use ordonnanz_platform::linux::tun::LinuxTun;
use ordonnanz_platform::linux_resolver::{
    LinuxResolverManager, ResolverError, SystemResolverRunner, recover_stale, system_dns_servers,
};

use crate::UpArgs;
use crate::driver_session::{
    RunningTunnel as SharedRunningTunnel, SessionDns, SessionOptions, SessionPlatform,
    SessionProbeFailure, SessionProbeMode, collect_probes, resolve_permit_server, session_state,
    start_session as start_shared_session, transport_permit_rules,
};
use crate::tun_routing::DirectEgress;

/// A long-lived tunnel started by `ordonnanzd serve --helper-socket ...` on Linux.
pub type RunningTunnel = SharedRunningTunnel<LinuxSession>;

/// Directory where the daemon persists Linux resolver snapshots.
fn resolver_state_dir(args: &UpArgs) -> PathBuf {
    if let Some(directory) = &args.state_dir {
        return directory.clone();
    }
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(|home| PathBuf::from(home).join(".local/state"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    state.join("ordonnanz")
}

/// Restore a Linux resolver snapshot left by a crashed daemon before serving readiness.
///
/// # Errors
///
/// Returns an error when the saved snapshot cannot be read or restored; the snapshot is kept.
pub fn recover_stale_resolver(state_dir: &Path) -> Result<bool, ResolverError> {
    recover_stale(&SystemResolverRunner, state_dir)
}

fn restore_resolver(
    manager: &mut LinuxResolverManager<SystemResolverRunner>,
    context: &str,
) -> Result<(), ResolverError> {
    if let Err(error) = manager.restore() {
        eprintln!(
            "ordonnanzd: {context}: {}",
            ordonnanz_observe::redaction::redact(&error.to_string())
        );
        return Err(error);
    }
    Ok(())
}

struct HelperLink {
    stream: std::os::unix::net::UnixStream,
    snapshot: u64,
}

type SharedHelper = Arc<Mutex<HelperLink>>;

impl HelperLink {
    fn new(stream: std::os::unix::net::UnixStream) -> Self {
        Self {
            stream,
            snapshot: 1,
        }
    }

    fn request(&mut self, request: Request) -> Result<(Reply, Option<std::os::fd::OwnedFd>)> {
        self.snapshot += 1;
        helper_client::request(&mut self.stream, &Envelope::new(self.snapshot, request))
            .context("helper request failed")
    }

    fn request_with_descriptor(
        &mut self,
        request: Request,
        descriptor: Option<RawFd>,
    ) -> Result<(Reply, Option<std::os::fd::OwnedFd>)> {
        self.snapshot += 1;
        helper_client::request_with_descriptor(
            &mut self.stream,
            &Envelope::new(self.snapshot, request),
            descriptor,
        )
        .context("helper request failed")
    }

    fn shutdown(&mut self) {
        let _ = self.request(Request::Shutdown);
    }
}

fn connect_helper(args: &UpArgs) -> Result<SharedHelper> {
    let socket = args.helper_socket.to_string_lossy().to_string();
    let stream = helper_client::connect(&socket)
        .with_context(|| format!("cannot connect to helper at {socket}"))?;
    Ok(Arc::new(Mutex::new(HelperLink::new(stream))))
}

pub(crate) fn release_kill_switch(args: &UpArgs) -> Result<()> {
    let helper = connect_helper(args)?;
    let mut link = lock_helper(&helper)?;
    expect_ok(&link.request(Request::ReleaseKillSwitch)?.0)
}

pub(crate) fn hold_kill_switch(args: &UpArgs) -> Result<()> {
    let helper = connect_helper(args)?;
    let mut link = lock_helper(&helper)?;
    expect_ok(
        &link
            .request(Request::HoldKillSwitch {
                bootstrap_dns: Vec::new(),
            })?
            .0,
    )
}

pub(crate) fn repair_interrupted_session(args: &UpArgs) -> Result<()> {
    let helper = connect_helper(args)?;
    let mut link = lock_helper(&helper)?;
    let (reply, _) = link.request(Request::ReconcileOwnedState)?;
    match reply.response {
        Response::Reconciled { .. } | Response::Ok => {}
        _ => bail!("helper refused recovery reconciliation"),
    }
    let _ = link.request(Request::FlushDnsCache);
    Ok(())
}

pub(crate) fn with_guarded_endpoint_dns<T>(
    args: &UpArgs,
    needs_dns: bool,
    resolve: impl FnOnce(&[IpAddr]) -> Result<T>,
) -> Result<T> {
    let servers: Vec<_> = if needs_dns {
        system_dns_servers(&SystemResolverRunner)
            .into_iter()
            .filter(|address| {
                !address.is_loopback() && !address.is_unspecified() && !address.is_multicast()
            })
            .take(4)
            .collect()
    } else {
        Vec::new()
    };
    let helper = connect_helper(args)?;
    let _marker = MarkerActivation::start(socket_marker(), &helper)?;
    expect_ok(
        &lock_helper(&helper)?
            .request(Request::HoldKillSwitch {
                bootstrap_dns: servers.clone(),
            })?
            .0,
    )?;
    let result = resolve(&servers);
    expect_ok(
        &lock_helper(&helper)?
            .request(Request::HoldKillSwitch {
                bootstrap_dns: Vec::new(),
            })?
            .0,
    )?;
    result
}

pub(crate) fn resolve_guarded_endpoint(
    outbound: &OutboundConfig,
    resolvers: &[IpAddr],
    stop: Option<&tokio::sync::watch::Receiver<()>>,
) -> Result<SocketAddr> {
    use ordonnanz_client_core::dns_server::UdpUpstream;
    use ordonnanz_dns::{Question, RecordType, Server, Upstream};

    let host = outbound.server().trim();
    if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
        return Ok(SocketAddr::new(ip, outbound.port()));
    }
    let upstream = UdpUpstream::new(Duration::from_secs(1), Some(TRANSPORT_MARK));
    for ip in resolvers {
        let server = Server {
            tag: "vpn-bootstrap".into(),
            address: format!("udp://{}", SocketAddr::new(*ip, 53)),
            detour: None,
        };
        for qtype in [RecordType::A, RecordType::Aaaa] {
            if stop.is_some_and(|stop| stop.has_changed().unwrap_or(true)) {
                bail!("Connection cancelled");
            }
            let question = Question {
                name: host.into(),
                qtype,
            };
            if let Ok(answer) = upstream.query(&server, &question) {
                if let Some(ip) = answer
                    .addresses
                    .into_iter()
                    .find(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback())
                {
                    return Ok(SocketAddr::new(ip, outbound.port()));
                }
            }
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        .context("Could not resolve the VPN server through a physical DNS resolver while the kill switch is on. Check system DNS or use the server IP.")
}

fn lock_helper(link: &SharedHelper) -> Result<MutexGuard<'_, HelperLink>> {
    link.lock()
        .map_err(|_| anyhow::anyhow!("helper link lock poisoned"))
}

#[derive(Default)]
struct HelperSocketMarker {
    active: Mutex<Option<SharedHelper>>,
}

impl HelperSocketMarker {
    fn mark_descriptor(&self, descriptor: RawFd, mark: u32) -> std::io::Result<()> {
        let link = self
            .active
            .lock()
            .map_err(|_| std::io::Error::other("helper socket marker lock poisoned"))?
            .clone()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "no active helper tunnel session can mark sockets",
                )
            })?;
        let mut guard = link
            .lock()
            .map_err(|_| std::io::Error::other("helper link lock poisoned"))?;
        let (reply, _) = guard
            .request_with_descriptor(Request::MarkSocket { mark }, Some(descriptor))
            .map_err(std::io::Error::other)?;
        match reply.response {
            Response::Ok => Ok(()),
            Response::Rejected { reason } => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("helper rejected socket mark: {reason:?}"),
            )),
            other => Err(std::io::Error::other(format!(
                "helper refused socket mark: {other:?}"
            ))),
        }
    }
}

impl ordonnanz_transport::SocketMarker for HelperSocketMarker {
    fn mark(&self, descriptor: RawFd, mark: u32) -> std::io::Result<()> {
        self.mark_descriptor(descriptor, mark)
    }
}

struct MarkerActivation {
    marker: Arc<HelperSocketMarker>,
    link: SharedHelper,
}

impl MarkerActivation {
    fn start(marker: Arc<HelperSocketMarker>, link: &SharedHelper) -> Result<Self> {
        let mut active = marker
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("helper socket marker lock poisoned"))?;
        if active.is_some() {
            bail!("another helper tunnel already owns socket marking");
        }
        *active = Some(Arc::clone(link));
        drop(active);
        Ok(Self {
            marker,
            link: Arc::clone(link),
        })
    }
}

impl Drop for MarkerActivation {
    fn drop(&mut self) {
        if let Ok(mut active) = self.marker.active.lock() {
            if active
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.link))
            {
                *active = None;
            }
        }
    }
}

static SOCKET_MARKER: OnceLock<Arc<HelperSocketMarker>> = OnceLock::new();

fn socket_marker() -> Arc<HelperSocketMarker> {
    SOCKET_MARKER
        .get_or_init(|| {
            let marker = Arc::new(HelperSocketMarker::default());
            let backend: Arc<dyn ordonnanz_transport::SocketMarker> = marker.clone();
            if let Err(error) = ordonnanz_transport::set_socket_marker(Some(backend)) {
                eprintln!("ordonnanzd: cannot install helper socket marker backend: {error}");
            }
            marker
        })
        .clone()
}

fn verify_helper_socket_mark() -> Result<()> {
    ordonnanz_transport::verify_socket_mark(TRANSPORT_MARK)
        .context("helper could not apply SO_MARK transport socket protection")
}

#[derive(Debug)]
struct HelperDenied(String);

impl std::fmt::Display for HelperDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "helper permission denied: {}", self.0)
    }
}

impl std::error::Error for HelperDenied {}

struct LinuxDirectEgress {
    helper: SharedHelper,
    direct_only: bool,
}

impl DirectEgress for LinuxDirectEgress {
    fn allow_direct(&self, destination: SocketAddr) -> Result<(), OutboundError> {
        if self.direct_only {
            return Ok(());
        }
        let mut link = self.helper.lock().map_err(|_| {
            OutboundError::Io(std::io::Error::other("helper connection lock is poisoned"))
        })?;
        let (reply, _) = link
            .request(Request::AllowDirect { destination })
            .map_err(|error| {
                OutboundError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    ordonnanz_observe::redaction::redact(&format!(
                        "direct destination permit failed: {error:#}"
                    )),
                ))
            })?;
        match reply.response {
            Response::Ok => Ok(()),
            Response::Rejected {
                reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
            } => Err(OutboundError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                ordonnanz_observe::redaction::redact(&format!(
                    "helper permission denied: {detail}"
                )),
            ))),
            other => Err(OutboundError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                ordonnanz_observe::redaction::redact(&format!(
                    "helper refused direct permit: {other:?}"
                )),
            ))),
        }
    }

    fn interface(&self) -> std::io::Result<String> {
        default_route_interface()
    }

    fn bind_socket(
        &self,
        fd: std::os::fd::RawFd,
        address: SocketAddr,
        interface: &str,
    ) -> std::io::Result<()> {
        if self.direct_only {
            let mut link = self
                .helper
                .lock()
                .map_err(|_| std::io::Error::other("helper link lock is poisoned"))?;
            let (reply, _) = link
                .request_with_descriptor(
                    Request::MarkSocket {
                        mark: TRANSPORT_MARK,
                    },
                    Some(fd),
                )
                .map_err(std::io::Error::other)?;
            match reply.response {
                Response::Ok => {}
                other => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("helper rejected direct socket mark: {other:?}"),
                    ));
                }
            }
        }
        bind_socket_to_interface(fd, interface, address.is_ipv6())
    }
}

struct LinuxLocalDnsBinder {
    interface: Option<String>,
}

impl LocalDnsBinder for LinuxLocalDnsBinder {
    fn bind(&self, socket: &UdpSocket, target: SocketAddr) -> Result<(), DnsError> {
        let interface = self.interface.as_deref().ok_or_else(|| {
            DnsError::Upstream(
                "no physical default interface is available for local DNS".to_string(),
            )
        })?;
        bind_socket_to_interface(socket.as_raw_fd(), interface, target.is_ipv6())
            .map_err(|error| DnsError::Upstream(format!("local DNS interface bind: {error}")))
    }
}

#[derive(Default)]
pub(crate) struct LinuxSession {
    helper: Option<SharedHelper>,
    marker_activation: Option<MarkerActivation>,
    resolver_manager: Option<LinuxResolverManager<SystemResolverRunner>>,
    physical_interface: Option<String>,
    direct_only: bool,
}

impl SessionPlatform for LinuxSession {
    type Device = LinuxTun;

    fn set_profile_switch_guard(&self, enabled: bool) -> Result<()> {
        let helper = self
            .helper
            .as_ref()
            .context("the tunnel helper session is unavailable")?;
        let mut link = helper
            .lock()
            .map_err(|_| anyhow::anyhow!("helper lock is poisoned"))?;
        expect_ok(&link.request(Request::SetProfileSwitchGuard { enabled })?.0)
    }

    fn profile_mark() -> Option<u32> {
        Some(TRANSPORT_MARK)
    }

    fn probe_mode() -> SessionProbeMode {
        SessionProbeMode::CollectAndStrict {
            use_local_dns: false,
        }
    }

    fn prepare(_args: &UpArgs, options: &SessionOptions) -> Result<Self> {
        Ok(Self {
            physical_interface: default_route_interface().ok(),
            direct_only: options.direct_only,
            ..Self::default()
        })
    }

    fn prepare_dns(
        &mut self,
        _args: &UpArgs,
        _profile_dns: &PipelineConfig,
        outbound: Option<&OutboundConfig>,
        runtime_state: &Arc<Runtime>,
        runtime_handle: &tokio::runtime::Handle,
        dns_timeout: Duration,
    ) -> Result<SessionDns> {
        let local_system_servers: Vec<SocketAddr> = system_dns_servers(&SystemResolverRunner)
            .into_iter()
            .map(|address| SocketAddr::new(address, 53))
            .collect();
        let binder: Option<Arc<dyn LocalDnsBinder>> = Some(Arc::new(LinuxLocalDnsBinder {
            interface: self.physical_interface.clone(),
        }));
        let upstream = match outbound {
            Some(outbound) => Arc::new(SplitDnsUpstream::new(
                outbound.clone(),
                dns_timeout,
                runtime_handle.clone(),
                Arc::clone(runtime_state),
                local_system_servers,
                binder,
                Some(TRANSPORT_MARK),
            )),
            None => Arc::new(SplitDnsUpstream::new_direct(
                dns_timeout,
                Arc::clone(runtime_state),
                local_system_servers,
                binder,
                Some(TRANSPORT_MARK),
            )),
        };
        Ok(SessionDns {
            upstream,
            direct_dns: Vec::new(),
        })
    }

    fn spawn_resolver(
        &mut self,
        runtime_state: &Arc<Runtime>,
        upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
        observer: ResolutionObserver,
    ) -> Result<LocalResolver> {
        Ok(spawn_runtime_split_resolver_with_observer(
            Arc::clone(runtime_state),
            upstream,
            observer,
        )?)
    }

    fn connect_and_bring_up(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permit_server: SocketAddr,
        redirect_port: Option<u16>,
        direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        self.connect_with_transport_permits(
            args,
            options,
            &BTreeSet::from([permit_server]),
            redirect_port,
            direct_dns,
        )
    }

    fn connect_with_transport_permits(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permits: &BTreeSet<SocketAddr>,
        redirect_port: Option<u16>,
        _direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        let helper = connect_helper(args)?;
        let marker_activation = MarkerActivation::start(socket_marker(), &helper)?;
        self.helper = Some(Arc::clone(&helper));
        self.marker_activation = Some(marker_activation);
        let mut guard = lock_helper(&helper)?;
        match bring_up(
            &mut guard,
            args,
            permits,
            redirect_port,
            options.linux_networkmanager_connectivity_workaround,
            options.kill_switch,
            options.private_direct,
        ) {
            Ok(tun) => Ok(tun),
            Err(error) => {
                guard.shutdown();
                drop(guard);
                self.teardown();
                Err(error)
            }
        }
    }

    fn post_bring_up(&mut self, args: &UpArgs, device: &Self::Device) -> Result<()> {
        if args.profile.is_some() {
            verify_helper_socket_mark()?;
        }
        let interface = device.name().to_string();
        let mut manager = LinuxResolverManager::new(&interface, resolver_state_dir(args));
        if let Err(error) = manager.apply() {
            bail!("cannot configure the Linux system resolver while the tunnel is active: {error}");
        }
        self.resolver_manager = Some(manager);
        Ok(())
    }

    fn direct_egress(&self) -> Option<Arc<dyn DirectEgress>> {
        self.helper.as_ref().map(|helper| {
            Arc::new(LinuxDirectEgress {
                helper: Arc::clone(helper),
                direct_only: self.direct_only,
            }) as Arc<dyn DirectEgress>
        })
    }

    fn transport_protected(&self, args: &UpArgs) -> bool {
        args.profile.is_some()
    }

    fn tunnel_egress(&self, args: &UpArgs, permit_server: SocketAddr) -> Option<IpAddr> {
        if args.profile.is_some() {
            Some(permit_server.ip())
        } else {
            None
        }
    }

    fn proxy_override(&mut self, report: bool) -> bool {
        match proxy_override_readback() {
            Ok(()) => {
                if report {
                    println!(
                        "ordonnanzd: proxy readback clean; no automatic proxy configuration active"
                    );
                }
                true
            }
            Err(detail) => {
                if report {
                    eprintln!("ordonnanzd: LI-12 proxy readback: {detail}");
                }
                false
            }
        }
    }

    fn fault(&self) -> Option<String> {
        None
    }

    fn teardown(&mut self) {
        let _ = self.teardown_checked();
    }

    fn teardown_checked(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        if let Some(mut manager) = self.resolver_manager.take() {
            if let Err(error) = restore_resolver(&mut manager, "resolver restore on tunnel stop") {
                errors.push(format!(
                    "resolver restore: {}",
                    ordonnanz_observe::redaction::redact(&error.to_string())
                ));
            }
        }
        self.marker_activation.take();
        if let Some(helper) = self.helper.take() {
            match helper.lock() {
                Ok(mut link) => match link.request(Request::Shutdown) {
                    Ok((reply, _)) => {
                        if let Err(error) = expect_ok(&reply) {
                            errors.push(format!(
                                "helper shutdown: {}",
                                ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                            ));
                        }
                    }
                    Err(error) => errors.push(format!(
                        "helper shutdown: {}",
                        ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                    )),
                },
                Err(_) => errors.push("helper link lock is poisoned".to_string()),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("Linux tunnel cleanup failed: {}", errors.join("; "))
        }
    }
}

const ROUTE_METRIC: u32 = 4242;
/// Address assigned to the host side of the TUN; the netstack gateway is `10.0.0.1`.
const TUN_ADDRESS_CIDR: &str = "10.0.0.2/24";

/// Bring the Linux helper/TUN session up. The guard drop rule is installed before any
/// route mutation and the server permit is installed last, preserving fail-closed ordering.
pub fn up(args: &UpArgs) -> Result<ExitCode> {
    if args.profile.is_some() {
        up_profile(args)
    } else {
        up_probe_only(args)
    }
}

fn helper_denied_exit(error: &anyhow::Error) -> Option<u8> {
    let denied = error.downcast_ref::<HelperDenied>()?;
    eprintln!("ordonnanzd: {denied}");
    eprintln!(
        "ordonnanzd: hint: authorize {POLKIT_ACTION_ID} through polkit or run the helper with the documented privileged fallback"
    );
    Some(77)
}

fn up_profile(args: &UpArgs) -> Result<ExitCode> {
    let options = SessionOptions {
        observer: None,
        prepared: None,
        route_overlay: None,
        private_direct: true,
        rule_sets_dir: None,
        report_proxy_readback: true,
        linux_networkmanager_connectivity_workaround: false,
        kill_switch: false,
        dns_preferences: DnsPreferences::default(),
        ipv6_policy: ordonnanz_client_core::platform::Ipv6Policy::Block,
        windows_bypass_prefixes: Vec::new(),
        strict_route: true,
        stop: None,
        direct_only: false,
    };
    match start_shared_session::<LinuxSession>(args, options) {
        Ok(tunnel) => {
            tunnel.stop();
            println!("ordonnanzd: connected; every leak invariant passed");
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            if let Some(failure) = error.downcast_ref::<SessionProbeFailure>() {
                eprintln!(
                    "ordonnanzd: not connected; failing invariants: {}",
                    failure.failed.join(", ")
                );
                if !failure.inconclusive.is_empty() {
                    eprintln!(
                        "ordonnanzd: inconclusive invariants: {}",
                        failure.inconclusive.join(", ")
                    );
                }
                eprintln!(
                    "ordonnanzd: torn down; the helper has removed routes and firewall state"
                );
                return Ok(ExitCode::from(3));
            }
            if let Some(code) = helper_denied_exit(&error) {
                return Ok(ExitCode::from(code));
            }
            Err(error)
        }
    }
}

fn up_probe_only(args: &UpArgs) -> Result<ExitCode> {
    let options = SessionOptions {
        observer: None,
        prepared: None,
        route_overlay: None,
        private_direct: true,
        rule_sets_dir: None,
        report_proxy_readback: true,
        linux_networkmanager_connectivity_workaround: false,
        kill_switch: false,
        dns_preferences: DnsPreferences::default(),
        ipv6_policy: ordonnanz_client_core::platform::Ipv6Policy::Block,
        windows_bypass_prefixes: Vec::new(),
        strict_route: true,
        stop: None,
        direct_only: false,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("cannot start the tunnel runtime")?;
    let mut platform = LinuxSession::prepare(args, &options)?;
    let permit_server = resolve_permit_server(args)?;
    let tun = match platform.connect_and_bring_up(args, &options, permit_server, None, &[]) {
        Ok(tun) => tun,
        Err(error) => {
            if let Some(code) = helper_denied_exit(&error) {
                runtime.shutdown_background();
                return Ok(ExitCode::from(code));
            }
            runtime.shutdown_background();
            return Err(error);
        }
    };
    if let Err(error) = platform.post_bring_up(args, &tun) {
        platform.teardown();
        drop(tun);
        runtime.shutdown_background();
        return Err(error);
    }
    let evidence = runtime.block_on(collect_probes(args, None, None));
    let proxy_override = platform.proxy_override(true);
    let state: PlatformState =
        session_state(&mut platform, args, permit_server, evidence, proxy_override);
    let report = evaluate(&state);
    let failed: Vec<&'static str> = report
        .failures()
        .iter()
        .map(|failure| failure.invariant.id())
        .collect();
    let inconclusive: Vec<&'static str> = report
        .inconclusive()
        .iter()
        .map(|result| result.invariant.id())
        .collect();
    platform.teardown();
    drop(tun);
    runtime.shutdown_background();

    if failed.is_empty() && inconclusive.is_empty() {
        println!("ordonnanzd: connected; every leak invariant passed");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "ordonnanzd: not connected; failing invariants: {}",
            failed.join(", ")
        );
        if !inconclusive.is_empty() {
            eprintln!(
                "ordonnanzd: inconclusive invariants: {}",
                inconclusive.join(", ")
            );
        }
        eprintln!("ordonnanzd: torn down; the helper has removed routes and firewall state");
        Ok(ExitCode::from(3))
    }
}

/// Start a long-lived Linux helper/TUN session through the shared session lifecycle.
///
/// # Errors
///
/// Returns an error when the profile or helper cannot be prepared, a probe invariant fails
/// or is inconclusive, or the tunnel runtime cannot be started; partial state is torn down.
pub(crate) fn start_session(args: &UpArgs, options: SessionOptions) -> Result<RunningTunnel> {
    start_shared_session::<LinuxSession>(args, options).map_err(|error| {
        if error.downcast_ref::<HelperDenied>().is_some() {
            error.context(format!("(hint: authorize {POLKIT_ACTION_ID})"))
        } else {
            error
        }
    })
}

pub(crate) fn set_idle_profile_switch_guard(args: &UpArgs, enabled: bool) -> Result<()> {
    let helper = connect_helper(args)?;
    let mut link = lock_helper(&helper)?;
    expect_ok(&link.request(Request::SetProfileSwitchGuard { enabled })?.0)
}

fn bring_up(
    link: &mut HelperLink,
    args: &UpArgs,
    permits: &BTreeSet<SocketAddr>,
    redirect_port: Option<u16>,
    linux_networkmanager_connectivity_workaround: bool,
    kill_switch: bool,
    private_direct: bool,
) -> Result<LinuxTun> {
    let (reply, descriptor) = link.request(Request::OpenTun {
        name: args.interface.clone(),
        mtu: args.mtu,
    })?;
    let info = match reply.response {
        Response::Tun(info) => info,
        Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
        } => return Err(HelperDenied(detail).into()),
        other => bail!("helper refused OpenTun: {other:?}"),
    };
    let descriptor = descriptor.context("the helper did not pass the TUN descriptor")?;
    let tun = LinuxTun::from_fd(descriptor, info.name.clone(), info.mtu);
    println!("ordonnanzd: interface {} up, mtu {}", info.name, info.mtu);

    if kill_switch {
        expect_ok(
            &link
                .request(Request::ArmKillSwitch {
                    endpoints: permits.iter().copied().collect(),
                })?
                .0,
        )
        .context("cannot enable the kill switch")?;
    }

    // Install the guard drop rule before any address/route mutation; the server permit is
    // added after routes and DNS capture in the final firewall refresh below.
    expect_ok(
        &link
            .request(Request::ApplyFirewall {
                rules: Vec::new(),
                allowed_marks: vec![TRANSPORT_MARK],
            })?
            .0,
    )?;

    expect_ok(
        &link
            .request(Request::SetAddress {
                cidr: TUN_ADDRESS_CIDR.to_string(),
            })?
            .0,
    )?;

    // Split defaults keep the host's own default route intact and are removable precisely.
    let routes = vec![
        Route {
            destination: "0.0.0.0/1".to_string(),
            gateway: None,
            interface: info.name.clone(),
            metric: ROUTE_METRIC,
        },
        Route {
            destination: "128.0.0.0/1".to_string(),
            gateway: None,
            interface: info.name.clone(),
            metric: ROUTE_METRIC,
        },
    ];
    expect_ok(&link.request(Request::ApplyRoutes { routes })?.0)?;

    expect_ok(
        &link
            .request(Request::ApplyBypass {
                prefixes: Vec::new(),
                private_direct,
            })?
            .0,
    )?;

    expect_ok(
        &link
            .request(Request::SetDnsCapture {
                enabled: true,
                redirect_port,
            })?
            .0,
    )?;

    expect_ok(
        &link
            .request(Request::ApplyFirewall {
                rules: transport_permit_rules(permits),
                allowed_marks: vec![TRANSPORT_MARK],
            })?
            .0,
    )?;

    // Optional compatibility workaround (off by default): NetworkManager's
    // physical-interface connectivity probe cannot leave through the guard firewall, so a
    // live TUN can make GNOME/KDE show a question-mark indicator even though traffic passes
    // through the tunnel. When the user enables the Linux alternative in Settings, the
    // helper temporarily remembers and suspends that probe and restores it on teardown; no
    // direct egress exception is installed.
    if linux_networkmanager_connectivity_workaround {
        expect_ok(
            &link
                .request(Request::SuspendNetworkManagerConnectivityCheck { suspended: true })?
                .0,
        )?;
    }

    Ok(tun)
}

fn expect_ok(reply: &Reply) -> Result<()> {
    match &reply.response {
        Response::Ok => Ok(()),
        Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
        } => Err(HelperDenied(detail.clone()).into()),
        other => bail!("helper refused the request: {other:?}"),
    }
}

fn proxy_override_readback() -> Result<(), String> {
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        if std::env::var_os(variable).is_some() {
            return Err(format!(
                "proxy variable {variable} is set in the process environment"
            ));
        }
    }
    let mut files = vec![std::path::PathBuf::from("/etc/environment")];
    if let Some(home) = std::env::var_os("HOME") {
        let directory = std::path::PathBuf::from(home).join(".config/environment.d");
        if let Ok(entries) = std::fs::read_dir(directory) {
            for entry in entries.flatten() {
                files.push(entry.path());
            }
        }
    }
    for path in files {
        if let Ok(contents) = std::fs::read_to_string(&path) {
            for line in contents.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                if let Some((key, _)) = trimmed.split_once('=') {
                    let key = key
                        .trim()
                        .trim_start_matches("export ")
                        .to_ascii_lowercase();
                    if matches!(key.as_str(), "http_proxy" | "https_proxy" | "all_proxy") {
                        return Err(format!("{} sets {key}", path.display()));
                    }
                }
            }
        }
    }
    Ok(())
}

const POLKIT_ACTION_ID: &str = "org.ordonnanz.helper.manage";

#[cfg(test)]
mod authorization_tests {
    use super::*;
    use ordonnanz_ipc::{RejectReason, Reply, Response};

    #[test]
    fn permission_denied_reply_maps_to_a_typed_denial() {
        let reply = Reply::new(
            1,
            Response::Rejected {
                reason: RejectReason::PermissionDenied {
                    detail: "polkit denied org.ordonnanz.helper.manage".to_string(),
                },
            },
        );
        let error = expect_ok(&reply).expect_err("denied");
        assert!(error.downcast_ref::<HelperDenied>().is_some());
        assert!(error.to_string().contains("polkit denied"));
    }

    #[test]
    fn helper_socket_marker_fails_closed_without_active_session() {
        let marker = HelperSocketMarker::default();
        let error = marker
            .mark_descriptor(0, TRANSPORT_MARK)
            .expect_err("must refuse without an active helper tunnel");
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
        assert!(error.to_string().contains("no active helper tunnel"));
    }
}
