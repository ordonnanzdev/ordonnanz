//! Windows helper/TUN bring-up loop over the privileged helper named pipes.
//!
//! Invariants: the unprivileged daemon owns profile credentials, routing policy, DNS
//! pipeline, probes and the flow ledger; the helper owns the Wintun adapter, routes, firewall
//! guard, NRPT capture and server/direct permits. Session orchestration, routed dialer and
//! leak evaluation are shared with Linux and macOS in [`crate::driver_session`]. Any probe
//! or setup failure tears the helper session down instead of returning a half-open tunnel.

use std::collections::HashSet;
use std::fs::File;
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::windows::io::{AsRawSocket as _, RawSocket};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::connector::OutboundConfig;
use ordonnanz_client_core::dns_server::{
    LocalDnsBinder, LocalResolver, ResolutionObserver, SplitDnsUpstream,
    spawn_runtime_split_resolver_on_port_with_observer,
};
use ordonnanz_client_core::outbound::OutboundError;
use ordonnanz_client_core::platform::PlatformState;
use ordonnanz_client_core::{Runtime, evaluate};
use ordonnanz_dns::{DnsError, DnsPreferences, PipelineConfig};
use ordonnanz_ipc::{Envelope, Reply, Request, Response, Route};
use ordonnanz_platform::windows::{
    bind_socket_source_address, bind_socket_to_interface, default_route_interface,
    primary_interface_address, system_dns_servers,
};
use ordonnanz_platform::windows_helper::{
    connect_helper_pipe, helper_packet_pipe_paths, helper_pipe_request, validate_helper_pipe_path,
};
use ordonnanz_platform::windows_packet::HelperTunDevice;

use crate::UpArgs;
use crate::driver_session::{
    RunningTunnel as SharedRunningTunnel, SessionDns, SessionOptions, SessionPlatform,
    SessionProbeFailure, SessionProbeMode, collect_probes, resolve_permit_server, session_state,
    start_session as start_shared_session,
};
use crate::tun_routing::DirectEgress;

const ROUTE_METRIC: u32 = 4242;
/// Address assigned to the host side of the Wintun adapter; the netstack gateway is
/// `10.0.0.1`.
const TUN_ADDRESS_CIDR: &str = "10.0.0.2/24";
/// Windows NRPT capture points at the daemon resolver on the loopback port.
const WINDOWS_DNS_CAPTURE_PORT: u16 = 53;

/// A long-lived Wintun tunnel started by `ordonnanzd serve --helper-socket ...` on Windows.
pub type RunningTunnel = SharedRunningTunnel<WindowsSession>;

#[derive(Debug)]
struct HelperDenied(String);

impl std::fmt::Display for HelperDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "helper permission denied: {}", self.0)
    }
}

impl std::error::Error for HelperDenied {}

struct HelperLink {
    stream: File,
    snapshot: u64,
    reserved_test_ports: Vec<std::os::windows::io::OwnedSocket>,
}

impl HelperLink {
    fn connect(pipe_path: &str) -> Result<Self> {
        validate_helper_pipe_path(pipe_path).context("invalid Windows helper pipe path")?;
        let stream = connect_helper_pipe(pipe_path)
            .with_context(|| format!("cannot connect to helper at {pipe_path}"))?;
        Ok(Self {
            stream,
            snapshot: 0,
            reserved_test_ports: Vec::new(),
        })
    }

    fn request(&mut self, request: Request) -> Result<Reply> {
        loop {
            self.snapshot = self.snapshot.saturating_add(1);
            let reply = helper_pipe_request(
                &mut self.stream,
                &Envelope::new(self.snapshot, request.clone()),
            )
            .context("helper request failed")?;
            if let Response::Rejected {
                reason:
                    ordonnanz_ipc::RejectReason::StaleSnapshot {
                        current,
                        offered: _,
                    },
            } = &reply.response
            {
                self.snapshot = *current;
                continue;
            }
            return Ok(reply);
        }
    }

    fn shutdown(&mut self) {
        let _ = self.request(Request::Shutdown);
    }
}

/// Ask the configured helper to release an interrupted tunnel using its repair operation.
pub(crate) fn repair_interrupted_session(args: &UpArgs) -> Result<()> {
    let mut link = HelperLink::connect(&args.helper_socket.to_string_lossy())?;
    expect_ok(&link.request(Request::Shutdown)?)
}

pub(crate) fn set_kill_switch(args: &UpArgs, enabled: bool) -> Result<()> {
    let mut link = HelperLink::connect(&args.helper_socket.to_string_lossy())?;
    let request = if enabled {
        Request::HoldKillSwitch {
            bootstrap_dns: Vec::new(),
        }
    } else {
        Request::ReleaseKillSwitch
    };
    expect_ok(&link.request(request)?)
}

pub(crate) fn with_guarded_endpoint_dns<T>(
    args: &UpArgs,
    resolve: impl FnOnce(&mut dyn FnMut(&OutboundConfig) -> Result<SocketAddr>) -> Result<T>,
    stop: Option<&tokio::sync::watch::Receiver<()>>,
) -> Result<T> {
    let mut link = HelperLink::connect(&args.helper_socket.to_string_lossy())?;
    expect_ok(&link.request(Request::HoldKillSwitch {
        bootstrap_dns: Vec::new(),
    })?)?;
    crate::driver_session::with_scoped_endpoint_dns(
        resolve,
        stop,
        default_route_interface,
        system_dns_servers,
        |socket, physical, address| {
            bind_socket_to_interface(socket.as_raw_socket(), physical, address.is_ipv6())
        },
        |source_port, destination, enabled| {
            expect_ok(&link.request(Request::SetTestSocketPermit {
                source_port,
                destination,
                udp: true,
                enabled,
            })?)
        },
    )
}

const DIRECT_INTERFACE_TTL: Duration = Duration::from_secs(5);

struct WindowsDirectEgress {
    helper: Arc<Mutex<HelperLink>>,
    interface: Mutex<Option<(String, Instant)>>,
    sources: Mutex<Vec<(String, bool, IpAddr)>>,
    direct_only: bool,
}

impl WindowsDirectEgress {
    fn new(helper: Arc<Mutex<HelperLink>>, direct_only: bool) -> Self {
        Self {
            helper,
            interface: Mutex::new(None),
            sources: Mutex::new(Vec::new()),
            direct_only,
        }
    }

    fn source_address(&self, interface: &str, ipv6: bool) -> std::io::Result<IpAddr> {
        if let Ok(sources) = self.sources.lock() {
            if let Some((_, _, address)) = sources
                .iter()
                .find(|(alias, family, _)| alias == interface && *family == ipv6)
            {
                return Ok(*address);
            }
        }
        let address = primary_interface_address(interface, ipv6)?;
        if let Ok(mut sources) = self.sources.lock() {
            sources.retain(|(alias, family, _)| !(alias == interface && *family == ipv6));
            sources.push((interface.to_string(), ipv6, address));
        }
        Ok(address)
    }
}

/// Keep the source port reserved until the helper removes its matching WFP filter.
pub(crate) struct TestSocketPermit {
    helper: Arc<Mutex<HelperLink>>,
    socket: Option<std::os::windows::io::OwnedSocket>,
    source_port: u16,
    destination: SocketAddr,
    udp: bool,
}

impl Drop for TestSocketPermit {
    fn drop(&mut self) {
        let helper = self.helper.clone();
        let socket = self.socket.take();
        let request = Request::SetTestSocketPermit {
            source_port: self.source_port,
            destination: self.destination,
            udp: self.udp,
            enabled: false,
        };
        tokio::task::spawn_blocking(move || {
            if let Ok(mut helper) = helper.lock() {
                if !matches!(
                    helper.request(request),
                    Ok(Reply {
                        response: Response::Ok,
                        ..
                    })
                ) {
                    helper.reserved_test_ports.extend(socket);
                }
            }
        });
    }
}

impl DirectEgress for WindowsDirectEgress {
    fn allow_test_socket(
        &self,
        socket: std::os::windows::io::OwnedSocket,
        source_port: u16,
        destination: SocketAddr,
        udp: bool,
    ) -> std::io::Result<TestSocketPermit> {
        let response = self
            .helper
            .lock()
            .map_err(|_| std::io::Error::other("helper connection lock is poisoned"))?
            .request(Request::SetTestSocketPermit {
                source_port,
                destination,
                udp,
                enabled: true,
            })
            .map_err(std::io::Error::other)?;
        expect_ok(&response).map_err(std::io::Error::other)?;
        Ok(TestSocketPermit {
            helper: self.helper.clone(),
            socket: Some(socket),
            source_port,
            destination,
            udp,
        })
    }

    fn allow_direct(&self, destination: SocketAddr) -> Result<(), OutboundError> {
        if self.direct_only {
            return Ok(());
        }
        let mut link = self.helper.lock().map_err(|_| {
            OutboundError::Io(std::io::Error::other("helper connection lock is poisoned"))
        })?;
        let reply = link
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
        if let Ok(cached) = self.interface.lock() {
            if let Some((interface, resolved_at)) = cached.as_ref() {
                if resolved_at.elapsed() < DIRECT_INTERFACE_TTL {
                    return Ok(interface.clone());
                }
            }
        }
        let interface = default_route_interface()?;
        if let Ok(mut cached) = self.interface.lock() {
            *cached = Some((interface.clone(), Instant::now()));
        }
        Ok(interface)
    }

    fn bind_socket(
        &self,
        socket: RawSocket,
        address: SocketAddr,
        interface: &str,
    ) -> std::io::Result<()> {
        let source = self.source_address(interface, address.is_ipv6())?;
        bind_socket_source_address(socket, source)?;
        bind_socket_to_interface(socket, interface, address.is_ipv6())
    }
}

type SharedHelperLink = Arc<Mutex<HelperLink>>;

struct WindowsLocalDnsBinder {
    helper_slot: Arc<Mutex<Option<SharedHelperLink>>>,
    interface: Option<String>,
    permitted: Mutex<HashSet<SocketAddr>>,
    direct_only: bool,
}

impl LocalDnsBinder for WindowsLocalDnsBinder {
    fn bind(&self, socket: &StdUdpSocket, target: SocketAddr) -> Result<(), DnsError> {
        let interface = self.interface.as_deref().ok_or_else(|| {
            DnsError::Upstream(
                "no physical default interface is available for local DNS".to_string(),
            )
        })?;
        let already_permitted = self.direct_only
            || match self.permitted.lock() {
                Ok(guard) => guard.contains(&target),
                Err(poisoned) => poisoned.into_inner().contains(&target),
            };
        if !already_permitted {
            let helper = match self.helper_slot.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            }
            .ok_or_else(|| {
                DnsError::Upstream("helper is not connected for local DNS permits".to_string())
            })?;
            let mut link = helper.lock().map_err(|_| {
                DnsError::Upstream("helper connection lock is poisoned".to_string())
            })?;
            let reply = link
                .request(Request::AllowDirect {
                    destination: target,
                })
                .map_err(|error| {
                    DnsError::Upstream(format!(
                        "local DNS permit {target}: {}",
                        ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                    ))
                })?;
            match reply.response {
                Response::Ok => {}
                other => {
                    return Err(DnsError::Upstream(format!(
                        "helper refused local DNS permit {target}: {other:?}"
                    )));
                }
            }
            drop(link);
            match self.permitted.lock() {
                Ok(mut guard) => {
                    guard.insert(target);
                }
                Err(poisoned) => {
                    poisoned.into_inner().insert(target);
                }
            }
        }
        bind_socket_to_interface(socket.as_raw_socket(), interface, target.is_ipv6())
            .map_err(|error| DnsError::Upstream(format!("local DNS interface bind: {error}")))
    }
}

pub(crate) struct WindowsSession {
    helper: Option<SharedHelperLink>,
    helper_slot: Arc<Mutex<Option<SharedHelperLink>>>,
    direct_only: bool,
}

impl Default for WindowsSession {
    fn default() -> Self {
        Self {
            helper: None,
            helper_slot: Arc::new(Mutex::new(None)),
            direct_only: false,
        }
    }
}

impl SessionPlatform for WindowsSession {
    type Device = HelperTunDevice;

    fn set_profile_switch_guard(&self, enabled: bool) -> Result<()> {
        let helper = self
            .helper
            .as_ref()
            .context("the tunnel helper session is unavailable")?;
        let mut link = helper
            .lock()
            .map_err(|_| anyhow::anyhow!("helper lock is poisoned"))?;
        expect_ok(&link.request(Request::SetProfileSwitchGuard { enabled })?)
    }

    fn profile_mark() -> Option<u32> {
        None
    }

    fn probe_mode() -> SessionProbeMode {
        SessionProbeMode::CollectAndStrict {
            use_local_dns: true,
        }
    }

    fn prepare(_args: &UpArgs, options: &SessionOptions) -> Result<Self> {
        Ok(Self {
            direct_only: options.direct_only,
            ..Self::default()
        })
    }

    fn startup_warnings(&self) -> Vec<(&'static str, String)> {
        crate::network_map::windows_startup_warnings()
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
        let local_system_servers: Vec<SocketAddr> = system_dns_servers()
            .unwrap_or_default()
            .into_iter()
            .map(|address| SocketAddr::new(address, WINDOWS_DNS_CAPTURE_PORT))
            .collect();
        let binder: Arc<dyn LocalDnsBinder> = Arc::new(WindowsLocalDnsBinder {
            helper_slot: Arc::clone(&self.helper_slot),
            interface: default_route_interface().ok(),
            permitted: Mutex::new(HashSet::new()),
            direct_only: self.direct_only,
        });
        let upstream = match outbound {
            Some(outbound) => Arc::new(SplitDnsUpstream::new(
                outbound.clone(),
                dns_timeout,
                runtime_handle.clone(),
                Arc::clone(runtime_state),
                local_system_servers,
                Some(binder),
                None,
            )),
            None => Arc::new(SplitDnsUpstream::new_direct(
                dns_timeout,
                Arc::clone(runtime_state),
                local_system_servers,
                Some(binder),
                None,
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
        spawn_runtime_split_resolver_on_port_with_observer(
            Arc::clone(runtime_state),
            upstream,
            observer,
            WINDOWS_DNS_CAPTURE_PORT,
        )
        .context("cannot bind the Windows loopback DNS resolver on 127.0.0.1:53")
    }

    fn connect_and_bring_up(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permit_server: SocketAddr,
        redirect_port: Option<u16>,
        _direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        self.connect_with_transport_permits(
            args,
            options,
            &std::collections::BTreeSet::from([permit_server]),
            redirect_port,
            &[],
        )
    }

    fn connect_with_transport_permits(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permits: &std::collections::BTreeSet<SocketAddr>,
        redirect_port: Option<u16>,
        _direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        let direct_only = options.direct_only;
        let server = if direct_only {
            if !permits.is_empty() {
                bail!("Optimizer-only mode does not permit VPN server endpoints");
            }
            None
        } else {
            Some(
                *permits
                    .first()
                    .filter(|_| permits.len() == 1)
                    .context("this tunnel driver requires one transport endpoint")?,
            )
        };
        let pipe = args.helper_socket.to_string_lossy().to_string();
        let (down_pipe, up_pipe) = helper_packet_pipe_paths(&pipe)?;
        let mut link = HelperLink::connect(&pipe)?;
        match bring_up(
            &mut link,
            args,
            options,
            server,
            redirect_port,
            &down_pipe,
            &up_pipe,
        ) {
            Ok(device) => {
                let helper = Arc::new(Mutex::new(link));
                match self.helper_slot.lock() {
                    Ok(mut slot) => *slot = Some(Arc::clone(&helper)),
                    Err(poisoned) => *poisoned.into_inner() = Some(Arc::clone(&helper)),
                }
                self.helper = Some(helper);
                self.direct_only = direct_only;
                Ok(device)
            }
            Err(error) => {
                link.shutdown();
                if error.downcast_ref::<HelperDenied>().is_none() {
                    // The daemon tears down partial state through the helper when the
                    // failure happened before the session was recorded.
                }
                Err(error)
            }
        }
    }

    fn post_bring_up(&mut self, _args: &UpArgs, _device: &Self::Device) -> Result<()> {
        Ok(())
    }

    fn direct_egress(&self) -> Option<Arc<dyn DirectEgress>> {
        self.helper.as_ref().map(|helper| {
            Arc::new(WindowsDirectEgress::new(
                Arc::clone(helper),
                self.direct_only,
            )) as Arc<dyn DirectEgress>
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

    fn proxy_override(&mut self, _report: bool) -> bool {
        true
    }

    fn fault(&self) -> Option<String> {
        None
    }

    fn teardown(&mut self) {
        match self.helper_slot.lock() {
            Ok(mut slot) => *slot = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        if let Some(helper) = self.helper.take() {
            if let Ok(mut link) = helper.lock() {
                link.shutdown();
            }
        }
    }
}

/// Start a long-lived Windows helper/Wintun tunnel through the shared session lifecycle.
///
/// # Errors
///
/// Returns an error when the profile or helper cannot be prepared, a probe invariant fails
/// or is inconclusive, or the tunnel runtime cannot be started; partial state is torn down.
pub(crate) fn start_session(args: &UpArgs, options: SessionOptions) -> Result<RunningTunnel> {
    start_shared_session::<WindowsSession>(args, options)
}

pub(crate) fn set_idle_profile_switch_guard(args: &UpArgs, enabled: bool) -> Result<()> {
    let pipe = args.helper_socket.to_string_lossy();
    let mut link = HelperLink::connect(&pipe)?;
    expect_ok(&link.request(Request::SetProfileSwitchGuard { enabled })?)
}

/// Bring a Windows tunnel up, run probes and tear it down again.
///
/// # Errors
///
/// Returns a setup error when the helper or profile cannot be prepared; probe failures map
/// to exit code 3 (or 77 for helper authorization denials).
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
        "ordonnanzd: hint: install and start the Windows helper service once with administrator approval, then retry"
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
        dns_preferences: DnsPreferences::default(),
        ipv6_policy: ordonnanz_client_core::platform::Ipv6Policy::Block,
        windows_bypass_prefixes: Vec::new(),
        strict_route: true,
        kill_switch: false,
        stop: None,
        direct_only: false,
    };
    match start_shared_session::<WindowsSession>(args, options) {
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
                    "ordonnanzd: torn down; the helper has removed routes, DNS and firewall state"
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
        dns_preferences: DnsPreferences::default(),
        ipv6_policy: ordonnanz_client_core::platform::Ipv6Policy::Block,
        windows_bypass_prefixes: Vec::new(),
        strict_route: true,
        kill_switch: false,
        stop: None,
        direct_only: false,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("cannot start the tunnel runtime")?;
    let mut platform = WindowsSession::prepare(args, &options)?;
    let permit_server = resolve_permit_server(args)?;
    let tun = match platform.connect_and_bring_up(args, &options, permit_server, Some(53), &[]) {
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
        eprintln!("ordonnanzd: torn down; the helper has removed routes, DNS and firewall state");
        Ok(ExitCode::from(3))
    }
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

fn bring_up(
    link: &mut HelperLink,
    args: &UpArgs,
    options: &SessionOptions,
    server: Option<SocketAddr>,
    redirect_port: Option<u16>,
    down_pipe: &str,
    up_pipe: &str,
) -> Result<HelperTunDevice> {
    if options.ipv6_policy == ordonnanz_client_core::platform::Ipv6Policy::Nat64 {
        bail!("Windows IPv6 NAT64 mode is not supported; choose IPv6 block or tunnel");
    }
    let direct_only = options.direct_only;
    if direct_only && server.is_some() {
        bail!("Optimizer-only mode does not permit a VPN server endpoint");
    }
    let reply = link.request(Request::OpenTun {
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
    if info.name.is_empty() || info.mtu == 0 {
        bail!("helper returned an invalid Wintun adapter description");
    }
    let device =
        HelperTunDevice::connect(down_pipe, up_pipe, info.name.clone(), usize::from(info.mtu))
            .with_context(|| {
                format!(
                    "cannot connect to the helper packet pipes for {}",
                    info.name
                )
            })?;
    println!("ordonnanzd: interface {} up, mtu {}", info.name, info.mtu);

    expect_ok(&link.request(Request::SetAddress {
        cidr: TUN_ADDRESS_CIDR.to_string(),
    })?)?;

    if !direct_only {
        // Fail-closed order: guard drop rule before any route or DNS change.
        expect_ok(&link.request(Request::ApplyFirewall {
            rules: Vec::new(),
            allowed_marks: Vec::new(),
        })?)?;
        expect_ok(&link.request(Request::SetStrictRoute {
            enabled: options.strict_route,
        })?)?;
    }

    let mut routes = vec![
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
    if options.ipv6_policy == ordonnanz_client_core::platform::Ipv6Policy::Tunnel {
        for destination in ["::/1", "8000::/1"] {
            routes.push(Route {
                destination: destination.to_string(),
                gateway: None,
                interface: info.name.clone(),
                metric: ROUTE_METRIC,
            });
        }
    }
    expect_ok(&link.request(Request::ApplyRoutes { routes })?)?;

    if !options.windows_bypass_prefixes.is_empty() {
        expect_ok(&link.request(Request::ApplyBypass {
            prefixes: options.windows_bypass_prefixes.clone(),
        })?)?;
    }

    expect_ok(&link.request(Request::SetDnsCapture {
        enabled: true,
        redirect_port: Some(redirect_port.unwrap_or(WINDOWS_DNS_CAPTURE_PORT)),
    })?)?;

    if let Some(server) = server.filter(|_| !direct_only) {
        let address_keyword = match server.ip() {
            IpAddr::V4(_) => "ip daddr",
            IpAddr::V6(_) => "ip6 daddr",
        };
        let permit_rules = vec![
            format!(
                "{address_keyword} {} tcp dport {} accept",
                server.ip(),
                server.port()
            ),
            format!(
                "{address_keyword} {} udp dport {} accept",
                server.ip(),
                server.port()
            ),
        ];
        expect_ok(&link.request(Request::ApplyFirewall {
            rules: permit_rules,
            allowed_marks: Vec::new(),
        })?)?;
    }
    Ok(device)
}
