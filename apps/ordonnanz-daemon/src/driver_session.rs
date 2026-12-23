//! Shared desktop tunnel-session lifecycle for the Linux, Windows and macOS daemon drivers.
//!
//! Invariants: profile validation, runtime/DNS/resolver construction, flow-loop spawn,
//! probes, watcher and teardown live here; platform modules keep device acquisition,
//! privileged helper calls, route/firewall/DNS operations and platform-specific direct-egress
//! binding/permit. Any probe or setup failure tears the platform session down instead of
//! returning a half-open tunnel, and the flow loop only reports connected after the shared
//! leak invariants pass under the platform's policy.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::connector::OutboundConfig;
use ordonnanz_client_core::dns_server::{LocalResolver, OutboundDnsUpstream, ResolutionObserver};
use ordonnanz_client_core::handoff::FlowHandoff;
use ordonnanz_client_core::netstack::{NetstackConfig, run_flow_loop, run_flow_loop_with_observer};
use ordonnanz_client_core::platform::{Family, Ipv6Policy, PlatformState};
use ordonnanz_client_core::probes::{
    canary_transfer, canary_transfer_async, check_local_dns, dns_query_a, stun_binding,
    stun_binding_through_outbound,
};
use ordonnanz_client_core::tun::TunDevice;
use ordonnanz_client_core::{FlowObserver, Runtime, RuntimeSnapshot, evaluate};
use ordonnanz_config::RouteConfig;
use ordonnanz_core::{Host, Target};
use ordonnanz_dns::{DnsPreferences, PipelineConfig};
use tokio::task::JoinHandle;

use crate::UpArgs;
use crate::profile::{DaemonProfile, load_profile_with_options_and_dns, resolve_outbound_server};
use crate::reload::{runtime_from_parts, spawn_profile_watcher_with_options};
use crate::tun_routing::{DirectEgress, DomainCache, RoutedFlowDialer};

/// How a platform's session evaluates leak probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionProbeMode {
    /// Verify the permitted endpoint and local DNS listener before reporting active.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    CheckResolver,
    /// Collect all probes concurrently and fail the session on failures or inconclusive
    /// results. Windows probes the captured resolver because strict-route blocks raw DNS.
    #[cfg_attr(
        target_os = "macos",
        allow(dead_code, reason = "Used by Linux and Windows")
    )]
    CollectAndStrict { use_local_dns: bool },
}

/// Previously resolved Linux transport addresses keyed by the original host and port.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) type ReconnectEndpoints = BTreeMap<(String, u16), SocketAddr>;

/// One validated profile revision shared by the daemon and the platform tunnel.
pub(crate) struct PreparedSession {
    /// Report a bounded, non-sensitive operation name to the current connection attempt.
    pub(crate) report: Box<dyn Fn(&'static str) + Send + Sync>,
    /// Append a redacted diagnostic line to the current connection attempt's core log.
    pub(crate) log: Box<dyn Fn(&'static str, String) + Send + Sync>,
    /// Wait for the VPN endpoint on the restored physical path before rebuilding.
    pub(crate) automatic_reconnect: bool,
    /// Resolved through the old tunnel before its routes were removed.
    pub(crate) switch_endpoints: Option<std::collections::BTreeMap<(String, u16), SocketAddr>>,

    /// Reuse endpoints while the kill switch blocks system DNS.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) reconnect_endpoints: Option<ReconnectEndpoints>,
    /// Per-upstream timeout independent of the platform leak probes.
    #[cfg(target_os = "macos")]
    pub(crate) dns_timeout: Duration,
    /// Flow limits and polling cadence captured when the connection starts.
    pub(crate) netstack: NetstackConfig,
    /// Compiled routing and DNS runtime.
    pub(crate) runtime: Arc<Runtime>,
    /// Primary outbound used for startup probes and the legacy single-server permit.
    pub(crate) outbound_tag: String,
    /// DNS policy compiled from the same profile.
    pub(crate) dns: PipelineConfig,
    /// Optimizer-only session: no VPN outbound, no transport endpoint, all flows direct.
    pub(crate) direct_only: bool,
}

/// Options passed by a platform wrapper into the shared session orchestration.
pub(crate) struct SessionOptions {
    pub(crate) observer: Option<Arc<dyn FlowObserver>>,
    pub(crate) prepared: Option<PreparedSession>,
    pub(crate) route_overlay: Option<RouteConfig>,
    pub(crate) rule_sets_dir: Option<PathBuf>,
    pub(crate) private_direct: bool,
    pub(crate) report_proxy_readback: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) linux_networkmanager_connectivity_workaround: bool,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) kill_switch: bool,
    pub(crate) dns_preferences: DnsPreferences,
    /// Configured IPv6 policy (`block` or `tunnel` on Windows; `nat64` is refused there).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) ipv6_policy: Ipv6Policy,
    /// Optional Windows OS prefix bypass list routed outside the tunnel.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) windows_bypass_prefixes: Vec<String>,
    /// Whether strict-route port 53/853 protection is enabled (default on Windows).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) strict_route: bool,
    /// The control backend signals a stop. Standalone probe runs have no sender.
    pub(crate) stop: Option<tokio::sync::watch::Receiver<()>>,
    /// Optimizer-only session prepared by the daemon (direct routing, no VPN endpoint).
    pub(crate) direct_only: bool,
}

/// DNS upstream and direct-DNS permit targets supplied by a platform adapter.
pub(crate) struct SessionDns {
    pub(crate) upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
    pub(crate) direct_dns: Vec<SocketAddr>,
}

/// Probe observations collected by the shared session.
#[derive(Debug, Default, Clone)]
pub(crate) struct ProbeEvidence {
    pub(crate) resolver: Option<IpAddr>,
    pub(crate) stun_observed: Option<IpAddr>,
    pub(crate) canary_verified: bool,
    dns_failure: Option<String>,
    stun_failure: Option<String>,
    canary_failure: Option<String>,
}

impl ProbeEvidence {
    fn log_messages(&self) -> Vec<(&'static str, String)> {
        let mut messages = Vec::new();
        if let Some(address) = self.resolver {
            messages.push(("info", format!("probe DNS passed via {address}")));
        } else if let Some(reason) = &self.dns_failure {
            messages.push(("warn", format!("probe DNS failed: {reason}")));
        }
        if let Some(address) = self.stun_observed {
            messages.push(("info", format!("probe STUN observed egress {address}")));
        } else if let Some(reason) = &self.stun_failure {
            messages.push(("warn", format!("probe STUN failed: {reason}")));
        }
        if self.canary_verified {
            messages.push((
                "info",
                "probe TCP echo passed: 1400-byte canary echoed through the tunnel".to_string(),
            ));
        } else if let Some(reason) = &self.canary_failure {
            messages.push(("warn", format!("probe TCP echo failed: {reason}")));
        }
        messages
    }
}

/// Typed probe-gate failure returned by [`start_session`].
#[derive(Debug)]
pub(crate) struct SessionProbeFailure {
    pub(crate) failed: Vec<&'static str>,
    pub(crate) inconclusive: Vec<&'static str>,
    dns_failure: Option<String>,
    stun_failure: Option<String>,
    canary_failure: Option<String>,
    strict: bool,
}

impl std::fmt::Display for SessionProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.strict {
            write!(
                formatter,
                "not connected; failing invariants: [{}]; inconclusive invariants: [{}]; torn down",
                self.failed.join(", "),
                self.inconclusive.join(", ")
            )?;
            if let Some(reason) = &self.dns_failure {
                write!(formatter, "; LI-4 DNS: {reason}")?;
            }
            if let Some(reason) = &self.stun_failure {
                write!(formatter, "; LI-11 STUN: {reason}")?;
            }
            if let Some(reason) = &self.canary_failure {
                write!(formatter, "; LI-13 TCP echo: {reason}")?;
            }
            Ok(())
        } else {
            write!(
                formatter,
                "not connected; failing invariants: [{}]; torn down",
                self.failed.join(", ")
            )
        }
    }
}

impl std::error::Error for SessionProbeFailure {}

/// The physical path returned but the selected VPN endpoint is not yet reachable.
#[derive(Debug)]
pub(crate) enum ReconnectNetworkPending {
    /// The operating system resolver has no usable address for a profile endpoint.
    EndpointDns,
    /// The freshly resolved endpoint cannot be reached on the physical network.
    EndpointTransport,
}

impl std::fmt::Display for ReconnectNetworkPending {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::EndpointDns => "waiting for DNS to resolve the VPN server",
            Self::EndpointTransport => "waiting for the VPN server on the restored network",
        })
    }
}

impl std::error::Error for ReconnectNetworkPending {}

/// Platform-specific pieces of a desktop tunnel session.
pub(crate) trait SessionPlatform: Sized + Send + 'static {
    /// TUN device type returned by the privileged bring-up path.
    type Device: TunDevice + 'static;

    /// Arm or finish the transition using the running helper session.
    fn set_profile_switch_guard(&self, enabled: bool) -> Result<()>;

    /// Linux routing mark applied to profile transport sockets, if any.
    fn profile_mark() -> Option<u32>;

    /// Probe policy for this platform's session bring-up.
    fn probe_mode() -> SessionProbeMode;

    /// Snapshot platform state that must exist before routes or helper calls change.
    fn prepare(args: &UpArgs, options: &SessionOptions) -> Result<Self>;

    /// Report competing adapters or proxy settings observed before helper setup.
    fn startup_warnings(&self) -> Vec<(&'static str, String)> {
        Vec::new()
    }

    /// Build the platform DNS upstream and direct-DNS permit list.
    fn prepare_dns(
        &mut self,
        args: &UpArgs,
        profile_dns: &PipelineConfig,
        outbound: Option<&OutboundConfig>,
        runtime_state: &Arc<Runtime>,
        runtime_handle: &tokio::runtime::Handle,
        dns_timeout: Duration,
    ) -> Result<SessionDns>;

    /// Spawn the platform's local captured DNS resolver.
    fn spawn_resolver(
        &mut self,
        runtime_state: &Arc<Runtime>,
        upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
        observer: ResolutionObserver,
    ) -> Result<LocalResolver>;

    /// Connect to the privileged helper and bring up the TUN interface, routes, firewall,
    /// DNS capture and permits in fail-closed order.
    fn connect_and_bring_up(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permit_server: SocketAddr,
        redirect_port: Option<u16>,
        direct_dns: &[SocketAddr],
    ) -> Result<Self::Device>;

    /// Bring up the TUN with every prepared endpoint, or reject before changing state.
    fn connect_with_transport_permits(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permits: &BTreeSet<SocketAddr>,
        redirect_port: Option<u16>,
        direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        let server = permits
            .first()
            .filter(|_| permits.len() == 1)
            .context("this tunnel driver requires one transport endpoint")?;
        self.connect_and_bring_up(args, options, *server, redirect_port, direct_dns)
    }

    /// Finish platform wiring that needs the device name (resolver manager, mark check).
    fn post_bring_up(&mut self, args: &UpArgs, device: &Self::Device) -> Result<()>;

    /// Direct-egress permit and binding hook for the routed flow dialer.
    fn direct_egress(&self) -> Option<Arc<dyn DirectEgress>>;

    /// Whether the transport path is protected from the tunnel for the invariant probe.
    fn transport_protected(&self, args: &UpArgs) -> bool;

    /// Tunnel egress address used by the egress-equality invariant.
    fn tunnel_egress(&self, args: &UpArgs, permit_server: SocketAddr) -> Option<IpAddr>;

    /// Whether automatic proxy configuration is overridden and readable.
    fn proxy_override(&mut self, report: bool) -> bool;

    /// Diagnose a platform fault after bring-up, such as a network change.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn fault(&self) -> Option<String>;

    /// Idempotently restore machine state and shut down the privileged helper.
    fn teardown(&mut self);

    /// Restore machine state and report a rejected or unconfirmed helper shutdown.
    fn teardown_checked(&mut self) -> Result<()> {
        self.teardown();
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct TunnelCleanupPending;

impl std::fmt::Display for TunnelCleanupPending {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Tunnel cleanup could not be confirmed")
    }
}
/// A running shared tunnel session bound to one platform adapter.
pub(crate) struct RunningTunnel<P: SessionPlatform> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) update: Option<Arc<crate::update_worker::Coordinator>>,
    platform: P,
    routes: Arc<RoutedFlowDialer>,
    service_tests: crate::control::service_tests::Pool,
    runtime: Option<tokio::runtime::Runtime>,
    flow_task: Option<JoinHandle<Result<(), ordonnanz_client_core::netstack::NetstackError>>>,
    watcher: Option<JoinHandle<()>>,
    observer_task: Option<JoinHandle<()>>,
    dns_selection_task: Option<JoinHandle<()>>,
    resolver: Option<LocalResolver>,
    upstream: Option<Arc<dyn ordonnanz_dns::Upstream + Send + Sync>>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    flow_failure: Arc<Mutex<Option<String>>>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    permit_server: Option<SocketAddr>,
    #[cfg(target_os = "macos")]
    startup_dns_warning: Arc<Mutex<Option<ordonnanz_control::daemon::StartupDnsWarning>>>,
    #[cfg(target_os = "macos")]
    dns_check_task: Option<JoinHandle<()>>,
}

impl<P: SessionPlatform> RunningTunnel<P> {
    pub(crate) fn service_tests(
        &self,
    ) -> Option<(tokio::runtime::Handle, crate::control::service_tests::Pool)> {
        Some((
            self.runtime.as_ref()?.handle().clone(),
            self.service_tests.clone(),
        ))
    }
    pub(crate) fn domain_routes(&self) -> &crate::tun_routing::downloads::Advisor {
        &self.routes.downloads
    }

    pub(crate) fn download_status(
        &self,
        choice: Option<ordonnanz_control::daemon::DownloadChoice>,
        session: &str,
    ) -> Result<serde_json::Value, ordonnanz_control::daemon::DaemonError> {
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| ordonnanz_control::daemon::DaemonError::invalid("Tunnel stopped"))?;
        self.routes
            .download_status(choice, session, runtime.handle())
    }

    /// Change the transition guard before tearing down the current tunnel or after bring-up.
    pub(crate) fn set_profile_switch_guard(&self, enabled: bool) -> Result<()> {
        self.platform.set_profile_switch_guard(enabled)
    }

    /// A finished packet task cannot carry traffic, including after a panic or cancellation.
    #[cfg(target_os = "windows")]
    pub(crate) fn packet_loop_stopped(&self) -> bool {
        self.flow_task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Return a diagnosed fault when the data path stopped or the platform reports one.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn fault(&self) -> Option<String> {
        if let Some(message) = self
            .flow_failure
            .lock()
            .ok()
            .and_then(|failure| failure.clone())
        {
            return Some(message);
        }
        self.platform.fault()
    }

    /// The permitted server endpoint used for the periodic reachability probe.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn permit_server(&self) -> Option<SocketAddr> {
        self.permit_server
    }

    /// Socket binding for an explicitly requested direct profile test.
    pub(crate) fn direct_test_egress(&self) -> Option<Arc<dyn crate::tun_routing::DirectEgress>> {
        self.platform.direct_egress()
    }

    /// The active platform DNS upstream, used by the control DNS test query so the query
    /// follows the same local/remote split path as live TUN traffic.
    #[allow(dead_code)]
    pub(crate) fn dns_upstream(&self) -> Option<Arc<dyn ordonnanz_dns::Upstream + Send + Sync>> {
        self.upstream.clone()
    }

    /// Advisory DNS finding from the background startup check.
    #[cfg(target_os = "macos")]
    pub(crate) fn startup_dns_warning(
        &self,
    ) -> Option<ordonnanz_control::daemon::StartupDnsWarning> {
        self.startup_dns_warning
            .lock()
            .ok()
            .and_then(|warning| *warning)
    }

    /// Tear the tunnel down, abort its tasks and restore machine state through the platform.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(crate) fn stop(self) {
        let _ = self.stop_checked();
    }

    /// Stop the session and report whether platform cleanup succeeded.
    pub(crate) fn stop_checked(mut self) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(handle) = self.dns_check_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.flow_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.watcher.take() {
            handle.abort();
        }
        if let Some(handle) = self.observer_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.dns_selection_task.take() {
            handle.abort();
        }
        let cleanup = self.platform.teardown_checked();
        self.resolver.take();
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
        cleanup
    }
}

/// Start a long-lived tunnel session using the shared lifecycle.
///
/// # Errors
///
/// Returns an error when the profile, DNS resolver, helper, probes or runtime cannot be
/// prepared; any partially built session is torn down before returning.
pub(crate) fn start_session<P: SessionPlatform>(
    args: &UpArgs,
    mut options: SessionOptions,
) -> Result<RunningTunnel<P>> {
    let direct_only = options
        .prepared
        .as_ref()
        .is_some_and(|session| session.direct_only)
        || options.direct_only;
    options.direct_only = direct_only;
    let path = if direct_only {
        None
    } else {
        Some(
            args.profile
                .clone()
                .context("serve tunnel mode requires a profile file")?,
        )
    };
    #[cfg(target_os = "macos")]
    let report_dns_health = options.prepared.is_some();
    let PreparedSession {
        report: progress,
        log,
        automatic_reconnect,
        switch_endpoints,
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        reconnect_endpoints,
        #[cfg(target_os = "macos")]
        dns_timeout,
        netstack,
        outbound_tag,
        dns,
        runtime: runtime_state,
        direct_only: prepared_direct_only,
    } = match options.prepared.take() {
        Some(session) => session,
        None => {
            let path = path
                .as_ref()
                .context("serve tunnel mode requires a profile file")?;
            let DaemonProfile {
                outbound_tag,
                outbounds,
                balancers,
                observatory,
                dns,
                router,
                ..
            } = load_profile_with_options_and_dns(
                path,
                P::profile_mark(),
                options.route_overlay.as_ref(),
                options.rule_sets_dir.as_deref(),
                &options.dns_preferences,
                false,
                options.private_direct,
            )?;
            let runtime = Arc::new(runtime_from_parts(
                router,
                with_probe_dns_fallback(dns.clone(), args.probe_dns),
                outbounds,
                balancers,
                observatory,
            )?);
            PreparedSession {
                report: Box::new(|_| {}),
                log: Box::new(|_, _| {}),
                automatic_reconnect: false,
                switch_endpoints: None,
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                reconnect_endpoints: None,
                #[cfg(target_os = "macos")]
                dns_timeout: Duration::from_secs(args.probe_timeout_secs.max(1)),
                netstack: NetstackConfig::default(),
                runtime,
                outbound_tag,
                dns,
                direct_only: false,
            }
        }
    };
    let direct_only = direct_only || prepared_direct_only;
    let snapshot = runtime_state.snapshot();
    if !direct_only
        && !cfg!(any(target_os = "linux", target_os = "macos"))
        && (snapshot.outbound_count() > 1
            || snapshot.has_balancers()
            || snapshot.observatory().is_some())
    {
        bail!("this tunnel driver cannot activate the profile's outbound routing");
    }
    let (permit_server, permits, outbound) = if direct_only {
        (None, BTreeSet::new(), None)
    } else {
        progress("server");
        let resolve_endpoints = |resolve: &mut dyn FnMut(&OutboundConfig) -> Result<SocketAddr>| {
            TunnelEndpoints::resolve(&snapshot, &outbound_tag, args.server.as_deref(), resolve)
        };
        #[cfg(target_os = "linux")]
        let resolve_current = || {
            if options.kill_switch {
                if let Some(previous) = &reconnect_endpoints {
                    resolve_endpoints(&mut |config| {
                        previous
                            .get(&(config.server().to_owned(), config.port()))
                            .copied()
                            .context("The saved VPN endpoint is unavailable")
                    })
                } else {
                    let needs_dns = snapshot.outbounds().any(|(_, config)| {
                        config
                            .server()
                            .trim()
                            .trim_matches(['[', ']'])
                            .parse::<std::net::IpAddr>()
                            .is_err()
                    });
                    crate::driver::with_guarded_endpoint_dns(args, needs_dns, |resolvers| {
                        resolve_endpoints(&mut |config| {
                            crate::driver::resolve_guarded_endpoint(
                                config,
                                resolvers,
                                options.stop.as_ref(),
                            )
                        })
                    })
                }
            } else {
                resolve_endpoints(&mut resolve_outbound_server)
            }
        };
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let resolve_current = || {
            if options.kill_switch {
                if let Some(previous) = &reconnect_endpoints {
                    resolve_endpoints(&mut |config| {
                        previous
                            .get(&(config.server().to_owned(), config.port()))
                            .copied()
                            .context("The saved VPN endpoint is unavailable")
                    })
                } else {
                    #[cfg(target_os = "macos")]
                    use crate::driver_macos::with_guarded_endpoint_dns;
                    #[cfg(target_os = "windows")]
                    use crate::driver_windows::with_guarded_endpoint_dns;
                    with_guarded_endpoint_dns(args, resolve_endpoints, options.stop.as_ref())
                }
            } else {
                resolve_endpoints(&mut resolve_outbound_server)
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let resolve_current = || resolve_endpoints(&mut resolve_outbound_server);
        let endpoints = if let Some(resolved) = &switch_endpoints {
            resolve_endpoints(&mut |config| {
                resolved
                    .get(&(config.server().to_owned(), config.port()))
                    .copied()
                    .context("The protected switch has no address for this server")
            })
        } else {
            resolve_current()
        };
        let endpoints = endpoints.map_err(|error| {
            if automatic_reconnect && error.is::<std::io::Error>() {
                return ReconnectNetworkPending::EndpointDns.into();
            }
            error
        })?;
        let permit_server = endpoints
            .addresses
            .get(outbound_tag.as_str())
            .copied()
            .context("primary transport has no prepared endpoint")?;
        if !runtime_state.pin_transport_outbounds(&endpoints.addresses, P::profile_mark()) {
            bail!("transport endpoint plan does not match the initial profile");
        }
        let outbound = runtime_state
            .snapshot()
            .outbound(&outbound_tag)
            .context("primary transport is missing from the profile")?
            .clone();
        (Some(permit_server), endpoints.permits(), Some(outbound))
    };
    let mut platform = P::prepare(args, &options)?;
    for (level, message) in platform.startup_warnings() {
        log(level, message);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("cannot start the tunnel runtime")?;
    #[cfg(windows)]
    let executable = std::env::current_exe()?.with_file_name("ordonnanzd.exe");
    #[cfg(windows)]
    let (initial, installed_version) = runtime
        .block_on(crate::update_worker::Worker::initial(&executable))
        .context("cannot start the installed transport core")?;
    #[cfg(not(target_os = "macos"))]
    let dns_timeout = Duration::from_secs(args.probe_timeout_secs.max(5));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let guarded_reconnect =
        automatic_reconnect && (options.kill_switch || switch_endpoints.is_some());
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let guarded_reconnect = false;
    if !direct_only && automatic_reconnect && !guarded_reconnect {
        progress("server");
        let outbound = outbound
            .as_ref()
            .context("primary transport is missing from the profile")?;
        let permit_server = permit_server.context("primary transport has no prepared endpoint")?;
        let mut physical = outbound.clone();
        physical.set_mark(None);
        let endpoint = check_transport_endpoint(
            permit_server,
            Some(&physical),
            dns_timeout.min(Duration::from_secs(5)),
        );
        match runtime.block_on(until_stopped(options.stop.clone(), endpoint)) {
            None => bail!("Connection cancelled"),
            Some(Ok(())) if platform.fault().is_none() => {}
            Some(_) => return Err(ReconnectNetworkPending::EndpointTransport.into()),
        }
    }
    progress("resolver");
    let session_dns = match platform.prepare_dns(
        args,
        &dns,
        outbound.as_ref(),
        &runtime_state,
        runtime.handle(),
        dns_timeout,
    ) {
        Ok(dns) => dns,
        Err(error) => {
            let cleanup = platform.teardown_checked();
            runtime.shutdown_background();
            cleanup.context(TunnelCleanupPending)?;
            return Err(error);
        }
    };
    if options
        .stop
        .as_ref()
        .is_some_and(|stop| stop.has_changed().unwrap_or(true))
    {
        let cleanup = platform.teardown_checked();
        runtime.shutdown_background();
        cleanup.context(TunnelCleanupPending)?;
        bail!("Connection cancelled");
    }
    let domain_cache = Arc::new(DomainCache::default());
    let cache_for_resolver = Arc::clone(&domain_cache);
    let resolution_observer: ResolutionObserver = Arc::new(move |domain, answers| {
        cache_for_resolver.record_resolution(domain, answers);
    });
    let entered = runtime.enter();
    let control_upstream = Arc::clone(&session_dns.upstream);
    let resolver =
        match platform.spawn_resolver(&runtime_state, session_dns.upstream, resolution_observer) {
            Ok(resolver) => resolver,
            Err(error) => {
                drop(entered);
                let cleanup = platform.teardown_checked();
                runtime.shutdown_background();
                cleanup.context(TunnelCleanupPending)?;
                return Err(error.context("cannot bind the local DNS resolver"));
            }
        };
    drop(entered);
    let redirect_port = resolver.port();
    log(
        "info",
        format!("local DNS resolver bound on 127.0.0.1:{redirect_port}"),
    );
    progress("routes");
    let direct_dns = if direct_only {
        &[][..]
    } else {
        session_dns.direct_dns.as_slice()
    };
    let tun = match platform.connect_with_transport_permits(
        args,
        &options,
        &permits,
        Some(redirect_port),
        direct_dns,
    ) {
        Ok(tun) => tun,
        Err(error) => {
            let cleanup = platform.teardown_checked();
            drop(resolver);
            runtime.shutdown_background();
            cleanup.context(TunnelCleanupPending)?;
            return Err(error);
        }
    };
    if let Err(error) = platform.post_bring_up(args, &tun) {
        let cleanup = platform.teardown_checked();
        drop(tun);
        drop(resolver);
        runtime.shutdown_background();
        cleanup.context(TunnelCleanupPending)?;
        return Err(error);
    }
    let direct_egress = platform.direct_egress();
    let flow_failure = Arc::new(Mutex::new(None));
    let flow_failure_slot = Arc::clone(&flow_failure);
    let watcher_mark = P::profile_mark();
    let watcher_overlay = options.route_overlay.clone();
    let watcher_rule_sets = options.rule_sets_dir.clone();
    let watcher_dns_preferences = options.dns_preferences.clone();
    let observer = options.observer.clone();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let mut update = None;
    let routes = Arc::new(RoutedFlowDialer::new(
        Arc::clone(&runtime_state),
        Arc::clone(&domain_cache),
        direct_egress.clone(),
    ));
    let (mut flow_task, watcher) = runtime.block_on(async {
        let watcher = match path.clone() {
            Some(path) => spawn_profile_watcher_with_options(
                Arc::clone(&runtime_state),
                path,
                watcher_mark,
                Duration::from_millis(250),
                watcher_overlay,
                watcher_rule_sets,
                watcher_dns_preferences,
            ),
            None => tokio::spawn(async { std::future::pending::<()>().await }),
        };
        let worker = routes.clone();
        // The coordinator must retain only the routing template. Holding a second
        // reference to the initial worker here would prevent retirement forever.
        #[cfg(windows)]
        let dialer = Arc::new(FlowHandoff::new(Arc::new(worker.generation(initial))));
        #[cfg(not(windows))]
        let dialer = Arc::new(FlowHandoff::new(worker.clone()));
        #[cfg(windows)]
        let candidate = Some((executable, installed_version));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let candidate = std::env::current_exe()
            .ok()
            .map(|path| (path, env!("CARGO_PKG_VERSION").to_owned()));
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if !direct_only
            && let (Some(canary), Some((executable, version)), Some(outbound)) =
                (args.probe_canary, candidate, outbound.as_ref())
        {
            update = Some(crate::update_worker::Coordinator::new(
                dialer.clone(),
                worker,
                executable,
                version,
                canary,
                outbound.clone(),
            ));
        }
        let config = NetstackConfig {
            mtu: usize::from(args.mtu),
            ..netstack
        };
        let flow_task = match observer {
            Some(observer) => {
                let slot = Arc::clone(&flow_failure_slot);
                tokio::spawn(async move {
                    let result = run_flow_loop_with_observer(tun, dialer, config, observer).await;
                    let message = match &result {
                        Ok(()) => "TUN flow loop stopped unexpectedly".to_string(),
                        Err(error) => format!("TUN flow loop failed: {error}"),
                    };
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(message);
                    }
                    result
                })
            }
            None => {
                let slot = Arc::clone(&flow_failure_slot);
                tokio::spawn(async move {
                    let result = run_flow_loop(tun, dialer, config).await;
                    let message = match &result {
                        Ok(()) => "TUN flow loop stopped unexpectedly".to_string(),
                        Err(error) => format!("TUN flow loop failed: {error}"),
                    };
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(message);
                    }
                    result
                })
            }
        };
        (flow_task, watcher)
    });
    let observer_task = runtime.spawn(ordonnanz_client_core::observatory::follow_observatory(
        Arc::clone(&runtime_state),
    ));
    let probe_mode = P::probe_mode();
    let checks = async {
        if direct_only {
            progress("probes");
            check_optimizer_ready(
                &routes,
                redirect_port,
                &args.canary_domain,
                args.probe_canary,
                dns_timeout,
            )
            .await?;
            return Ok(ProbeEvidence::default());
        }
        let permit_server = permit_server.context("primary transport has no prepared endpoint")?;
        let outbound = outbound
            .as_ref()
            .context("primary transport is missing from the profile")?;
        if guarded_reconnect {
            progress("server");
            check_transport_endpoint(permit_server, Some(outbound), dns_timeout)
                .await
                .map_err(|_| ReconnectNetworkPending::EndpointTransport)?;
        }
        match probe_mode {
            SessionProbeMode::CollectAndStrict { use_local_dns } => {
                progress("probes");
                let evidence =
                    collect_probes(args, Some(outbound), use_local_dns.then_some(redirect_port))
                        .await;
                for (level, message) in evidence.log_messages() {
                    log(level, message);
                }
                Ok(evidence)
            }
            SessionProbeMode::CheckResolver => {
                progress("readiness");
                #[cfg(target_os = "macos")]
                if report_dns_health {
                    check_transport_endpoint(permit_server, Some(outbound), dns_timeout).await?;
                    return Ok(ProbeEvidence::default());
                }
                check_tun_ready(
                    permit_server,
                    Some(outbound),
                    redirect_port,
                    &args.canary_domain,
                    dns_timeout,
                    &progress,
                )
                .await?;
                Ok(ProbeEvidence::default())
            }
        }
    };
    let readiness = runtime
        .block_on(until_stopped(
            options.stop.clone(),
            monitor_startup(&mut flow_task, checks),
        ))
        .unwrap_or_else(|| Err(anyhow::anyhow!("Connection cancelled")))
        .and_then(|evidence| {
            if direct_only {
                progress("invariants");
                return check_handoff(&flow_task, options.stop.as_ref());
            }
            let permit_server =
                permit_server.context("primary transport has no prepared endpoint")?;
            progress("invariants");
            let proxy_override = platform.proxy_override(options.report_proxy_readback);
            let dns_failure = evidence.dns_failure.clone();
            let stun_failure = evidence.stun_failure.clone();
            let canary_failure = evidence.canary_failure.clone();
            let state = session_state(&mut platform, args, permit_server, evidence, proxy_override);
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
            let strict = matches!(probe_mode, SessionProbeMode::CollectAndStrict { .. });
            if !failed.is_empty() || (strict && !inconclusive.is_empty()) {
                Err(anyhow::Error::new(SessionProbeFailure {
                    failed,
                    inconclusive,
                    dns_failure,
                    stun_failure,
                    canary_failure,
                    strict,
                }))
            } else {
                // Platform readback can take time after the last asynchronous check.
                check_handoff(&flow_task, options.stop.as_ref())
            }
        });
    if let Err(error) = readiness {
        flow_task.abort();
        watcher.abort();
        observer_task.abort();
        let cleanup = platform.teardown_checked();
        drop(resolver);
        runtime.shutdown_background();
        cleanup.context(TunnelCleanupPending)?;
        return Err(error);
    }
    let vpn_upstream: Option<Arc<dyn ordonnanz_dns::Upstream + Send + Sync>> =
        outbound.as_ref().map(|config| {
            Arc::new(OutboundDnsUpstream::new(
                config.clone(),
                dns_timeout,
                runtime.handle().clone(),
            )) as Arc<dyn ordonnanz_dns::Upstream + Send + Sync>
        });
    let country_egress = if direct_only {
        direct_egress
    } else {
        direct_egress.filter(|_| options.dns_preferences.local == "auto" && !options.kill_switch)
    };
    let require_hybrid = outbound
        .as_ref()
        .is_some_and(OutboundConfig::requires_hybrid_key_exchange);
    let dns_selection_task = runtime.spawn(measure_automatic_dns(
        Arc::clone(&runtime_state),
        Arc::clone(&control_upstream),
        vpn_upstream,
        country_egress,
        require_hybrid,
    ));
    #[cfg(target_os = "macos")]
    let startup_dns_warning = Arc::new(Mutex::new(None));
    #[cfg(target_os = "macos")]
    let dns_check_task = report_dns_health.then(|| {
        let warning = Arc::clone(&startup_dns_warning);
        let upstream = Arc::clone(&control_upstream);
        let canary = args.canary_domain.clone();
        runtime.spawn(async move {
            let result = crate::startup_dns::inspect_startup_dns(
                &runtime_state,
                &dns,
                upstream,
                redirect_port,
                &canary,
                dns_timeout,
            )
            .await;
            if let Ok(mut warning) = warning.lock() {
                *warning = result;
            }
        })
    });
    Ok(RunningTunnel {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        update,
        platform,
        routes,
        service_tests: Default::default(),
        runtime: Some(runtime),
        flow_task: Some(flow_task),
        watcher: Some(watcher),
        observer_task: Some(observer_task),
        dns_selection_task: Some(dns_selection_task),
        resolver: Some(resolver),
        upstream: Some(control_upstream),
        #[cfg(target_os = "macos")]
        startup_dns_warning,
        #[cfg(target_os = "macos")]
        dns_check_task,
        flow_failure,
        permit_server,
    })
}

/// Measure fixed test questions on each resolver's path after tunnel startup.
async fn measure_automatic_dns(
    runtime: Arc<Runtime>,
    local_upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
    vpn_upstream: Option<Arc<dyn ordonnanz_dns::Upstream + Send + Sync>>,
    country_egress: Option<Arc<dyn DirectEgress>>,
    require_hybrid: bool,
) {
    loop {
        let snapshot = runtime.snapshot();
        let generation = snapshot.generation();
        let pipeline = snapshot.dns_pipeline();
        let mut probes = tokio::task::JoinSet::new();
        // Measure the connected VPN even if the profile routes or rejects the test name
        // differently. The pinned outbound used here belongs to this TUN session.
        if let Some(vpn_upstream) = &vpn_upstream {
            for server in pipeline.automatic_servers(None).filter(|server| {
                ordonnanz_dns::server_path_label(server, ordonnanz_dns::RouteDisposition::Proxy)
                    == "tunnel"
            }) {
                spawn_dns_probe(
                    &mut probes,
                    server.clone(),
                    Arc::clone(vpn_upstream),
                    generation,
                );
            }
        }

        let country = match country_egress
            .as_ref()
            .filter(|_| pipeline.needs_local_country_lookup())
        {
            Some(egress) => {
                crate::dns_region::direct_country(Arc::clone(egress), require_hybrid).await
            }
            None => None,
        };
        if generation == runtime.snapshot().generation() {
            for server in pipeline
                .automatic_servers(country.as_deref())
                .filter(|server| {
                    ordonnanz_dns::server_path_label(server, ordonnanz_dns::RouteDisposition::Proxy)
                        == "local"
                })
            {
                spawn_dns_probe(
                    &mut probes,
                    server.clone(),
                    Arc::clone(&local_upstream),
                    generation,
                );
            }
        }
        let mut results = std::collections::HashMap::new();
        while let Some(reply) = probes.join_next().await {
            if let Ok((tag, elapsed)) = reply {
                results.insert(tag, elapsed);
            }
        }
        pipeline.record_probe_times(results, country);
        // Refresh on policy reload, or periodically on the same connection.
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if runtime.snapshot().generation() != generation {
                break;
            }
        }
    }
}

fn spawn_dns_probe(
    probes: &mut tokio::task::JoinSet<(String, Option<Duration>)>,
    server: ordonnanz_dns::Server,
    upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
    generation: u64,
) {
    use ordonnanz_dns::{Question, RecordType};

    probes.spawn_blocking(move || {
        let question = Question {
            name: "example.com".to_string(),
            qtype: RecordType::A,
        };
        let started = std::time::Instant::now();
        let elapsed = upstream
            .query_at_generation(&server, &question, generation)
            .ok()
            .filter(|answer| {
                answer
                    .addresses
                    .iter()
                    .any(|ip| ip.is_ipv4() && crate::control::is_public_ip(*ip))
            })
            .map(|_| started.elapsed());
        (server.tag, elapsed)
    });
}

/// Build the common invariant snapshot from shared evidence and platform facts.
pub(crate) fn session_state<P: SessionPlatform>(
    platform: &mut P,
    args: &UpArgs,
    permit_server: SocketAddr,
    evidence: ProbeEvidence,
    proxy_override: bool,
) -> PlatformState {
    PlatformState {
        enabled_families: vec![Family::V4, Family::V6],
        routed_families: vec![Family::V4],
        blocked_families: vec![Family::V6],
        drop_rule: true,
        drop_rule_persistent: true,
        dns_capture: vec![53],
        resolver: evidence.resolver,
        transport_protected: platform.transport_protected(args),
        permits: vec![permit_server],
        exclusions: Vec::new(),
        ipv6: Ipv6Policy::Block,
        proxy_override,
        mtu: args.mtu,
        stun_observed: evidence.stun_observed,
        tunnel_egress: platform.tunnel_egress(args, permit_server),
        dns_query_exit: None,
        connection_egress: None,
        canary_verified: evidence.canary_verified,
        probes_reported: true,
        escalated: false,
    }
}

/// Complete endpoint plan for a tunnel startup. Connector DNS runs before the helper acts.
#[derive(Debug)]
struct TunnelEndpoints<'a> {
    addresses: BTreeMap<&'a str, SocketAddr>,
}

impl<'a> TunnelEndpoints<'a> {
    fn resolve(
        snapshot: &'a RuntimeSnapshot,
        primary_tag: &str,
        server_override: Option<&str>,
        mut resolve: impl FnMut(&OutboundConfig) -> Result<SocketAddr>,
    ) -> Result<Self> {
        let primary_config = snapshot
            .outbound(primary_tag)
            .context("primary transport is missing from the profile")?;
        let primary = resolve(primary_config)?;
        if let Some(raw) = server_override {
            if resolve_endpoint(raw)? != primary {
                bail!("--server does not match the profile outbound endpoint");
            }
        }

        let mut addresses = BTreeMap::new();
        let mut resolved =
            BTreeMap::from([((primary_config.server(), primary_config.port()), primary)]);
        for (tag, config) in snapshot.outbounds() {
            let endpoint = match resolved.entry((config.server(), config.port())) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    *entry.insert(resolve(config)?)
                }
            };
            addresses.insert(tag, endpoint);
        }
        Ok(Self { addresses })
    }

    fn permits(&self) -> BTreeSet<SocketAddr> {
        self.addresses.values().copied().collect()
    }
}

/// Render one firewall request for the entire TCP and UDP transport endpoint set.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn transport_permit_rules(servers: &BTreeSet<SocketAddr>) -> Vec<String> {
    servers
        .iter()
        .flat_map(|server| {
            let keyword = if server.is_ipv4() {
                "ip daddr"
            } else {
                "ip6 daddr"
            };
            ["tcp", "udp"].map(|protocol| {
                format!(
                    "{keyword} {} {protocol} dport {} accept",
                    server.ip(),
                    server.port()
                )
            })
        })
        .collect()
}

/// Resolve an endpoint through a physical DNS socket whose firewall permit is scoped to
/// the bound port, resolver, and lifetime of the query.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) fn with_scoped_endpoint_dns<T>(
    resolve: impl FnOnce(&mut dyn FnMut(&OutboundConfig) -> Result<SocketAddr>) -> Result<T>,
    stop: Option<&tokio::sync::watch::Receiver<()>>,
    default_route_interface: impl FnOnce() -> std::io::Result<String>,
    system_dns_servers: impl FnOnce() -> std::io::Result<Vec<std::net::IpAddr>>,
    bind: impl Fn(&std::net::UdpSocket, &str, SocketAddr) -> std::io::Result<()>,
    mut permit: impl FnMut(u16, SocketAddr, bool) -> Result<()>,
) -> Result<T> {
    use ordonnanz_client_core::dns_server::UdpUpstream;
    use ordonnanz_dns::{Question, RecordType};
    use std::net::UdpSocket;

    let physical =
        default_route_interface().context("no physical interface for VPN endpoint DNS")?;
    let servers: Vec<_> = system_dns_servers()
        .unwrap_or_default()
        .into_iter()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .take(4)
        .collect();
    let upstream = UdpUpstream::new(Duration::from_secs(1), None);

    resolve(&mut |config| {
        let host = config.server().trim();
        if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
            return Ok(SocketAddr::new(ip, config.port()));
        }
        for server in &servers {
            let address = SocketAddr::new(*server, 53);
            for qtype in [RecordType::A, RecordType::Aaaa] {
                if stop.is_some_and(|stop| stop.has_changed().unwrap_or(true)) {
                    bail!("Connection cancelled");
                }
                let socket = UdpSocket::bind(if address.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                })?;
                let source_port = socket.local_addr()?.port();
                bind(&socket, &physical, address)?;
                permit(source_port, address, true)?;
                let answer = upstream.query_bound(
                    &socket,
                    address,
                    &Question {
                        name: host.into(),
                        qtype,
                    },
                );
                permit(source_port, address, false)?;
                if let Ok(answer) = answer {
                    if let Some(ip) = answer
                        .addresses
                        .into_iter()
                        .find(|ip| !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified())
                    {
                        return Ok(SocketAddr::new(ip, config.port()));
                    }
                }
            }
        }
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            .context("Could not resolve the VPN server through the physical DNS resolver while the kill switch is on. Check system DNS or use the server IP.")
    })
}

/// Resolve the explicit server endpoint for a standalone tunnel probe.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) fn resolve_permit_server(args: &UpArgs) -> Result<SocketAddr> {
    let server = args
        .server
        .as_deref()
        .context("--server is required when no --profile is supplied")?;
    resolve_endpoint(server)
}

fn resolve_endpoint(raw: &str) -> Result<SocketAddr> {
    if let Ok(address) = raw.parse::<SocketAddr>() {
        return Ok(address);
    }
    let mut addresses = raw
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve server endpoint {raw}"))?;
    addresses
        .next()
        .with_context(|| format!("server endpoint {raw} resolved to no address"))
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use ordonnanz_dns::Pipeline;
    use ordonnanz_route::Router;

    fn runtime(servers: &[(&str, &str, u16)]) -> Runtime {
        let outbounds = servers
            .iter()
            .map(|(tag, server, port)| {
                (
                    tag.to_string(),
                    OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
                        udp_mode: Default::default(),
                        server: server.to_string(),
                        port: *port,
                        uuid: "00000000-0000-4000-8000-000000000001".to_string(),
                        flow: None,
                        encryption: None,
                        tls: None,
                        xhttp: None,
                        post_quantum: Default::default(),
                        mark: None,
                    }),
                )
            })
            .collect();
        let router = Router::compile(&[], "primary").expect("router");
        let dns = Pipeline::new(PipelineConfig::default()).expect("DNS");
        Runtime::with_outbounds(router, dns, outbounds)
    }

    #[test]
    fn prepares_both_address_families_and_reuses_identical_permits() {
        let runtime = runtime(&[
            ("primary", "192.0.2.10", 443),
            ("same", "192.0.2.10", 443),
            ("second-port", "192.0.2.10", 8443),
            ("ipv6", "2001:db8::1", 443),
        ]);
        let snapshot = runtime.snapshot();
        let plan = TunnelEndpoints::resolve(
            &snapshot,
            "primary",
            Some("192.0.2.10:443"),
            resolve_outbound_server,
        )
        .expect("endpoint plan");

        assert_eq!(plan.addresses.len(), 4);
        assert_eq!(plan.addresses["same"], plan.addresses["primary"]);
        assert_eq!(plan.addresses["second-port"].port(), 8443);
        assert!(plan.addresses["ipv6"].is_ipv6());
        assert_eq!(plan.permits().len(), 3);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(
            transport_permit_rules(&plan.permits()),
            [
                "ip daddr 192.0.2.10 tcp dport 443 accept",
                "ip daddr 192.0.2.10 udp dport 443 accept",
                "ip daddr 192.0.2.10 tcp dport 8443 accept",
                "ip daddr 192.0.2.10 udp dport 8443 accept",
                "ip6 daddr 2001:db8::1 tcp dport 443 accept",
                "ip6 daddr 2001:db8::1 udp dport 443 accept",
            ],
        );
    }

    #[test]
    fn refuses_a_primary_override_that_names_a_different_endpoint() {
        let runtime = runtime(&[("primary", "192.0.2.10", 443)]);
        let snapshot = runtime.snapshot();

        let error = TunnelEndpoints::resolve(
            &snapshot,
            "primary",
            Some("192.0.2.10:8443"),
            resolve_outbound_server,
        )
        .expect_err("mismatched override");
        assert!(error.to_string().contains("--server does not match"));
    }

    #[test]
    fn refuses_to_return_a_partial_plan() {
        let runtime = runtime(&[("primary", "192.0.2.10", 443), ("incomplete", "", 0)]);
        let snapshot = runtime.snapshot();

        assert!(
            TunnelEndpoints::resolve(&snapshot, "primary", None, resolve_outbound_server).is_err()
        );
        assert!(
            TunnelEndpoints::resolve(&snapshot, "missing", None, resolve_outbound_server).is_err()
        );
    }
}

/// Add a probe DNS fallback server to profiles that have no DNS servers configured.
pub(crate) fn with_probe_dns_fallback(
    mut dns: PipelineConfig,
    probe_dns: Option<SocketAddr>,
) -> PipelineConfig {
    if dns.servers.is_empty()
        && let Some(address) = probe_dns
    {
        dns.servers.push(ordonnanz_dns::Server {
            tag: "probe-dns".to_string(),
            address: format!("udp://{address}"),
            detour: None,
        });
        dns.final_server = Some("probe-dns".to_string());
    }
    dns
}

// Use the installed split resolver so the normal routing and DNS policy applies.
// The outer deadline allows a second resolver attempt without an unbounded wait.
async fn check_tun_ready(
    server: SocketAddr,
    outbound: Option<&OutboundConfig>,
    port: u16,
    domain: &str,
    timeout: Duration,
    progress: &dyn Fn(&'static str),
) -> Result<()> {
    let deadline = timeout.saturating_mul(2) + Duration::from_secs(1);
    let server = check_transport_endpoint(server, outbound, timeout);
    let dns = async {
        ordonnanz_client_core::probes::check_local_dns(port, domain, deadline)
            .await
            .context("Tunnel DNS check failed. Check the resolver or increase its timeout")
    };
    tokio::pin!(server, dns);
    tokio::select! {
        result = &mut server => {
            result?;
            progress("dns_reply");
            dns.await
        }
        result = &mut dns => {
            result?;
            progress("server_reply");
            server.await
        }
    }
}

async fn check_optimizer_ready(
    routes: &RoutedFlowDialer,
    port: u16,
    domain: &str,
    canary: Option<SocketAddr>,
    timeout: Duration,
) -> Result<()> {
    use ordonnanz_client_core::netstack::FlowDialer as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let deadline = timeout.saturating_mul(2) + Duration::from_secs(1);
    let dns = async {
        check_local_dns(port, domain, deadline)
            .await
            .context("Optimizer DNS check failed. Check the local resolver or increase its timeout")
    };
    let direct = async {
        let Some(server) = canary else {
            return Ok(());
        };
        let host = match server.ip() {
            IpAddr::V4(address) => Host::Ipv4(address),
            IpAddr::V6(address) => Host::Ipv6(address),
            #[allow(unreachable_patterns)]
            _ => bail!("unsupported canary address"),
        };
        let target = Target::new(host, server.port());
        let mut payload = [0x5A_u8; 1400];
        payload[1399] = b'\n';
        let mut stream = tokio::time::timeout(timeout, routes.dial(target))
            .await
            .map_err(|_| anyhow::anyhow!("Optimizer direct connection timed out"))?
            .map_err(|error| anyhow::anyhow!("Optimizer direct connection failed: {error}"))?;
        stream
            .write_all(&payload)
            .await
            .context("Optimizer direct probe write failed")?;
        stream
            .shutdown()
            .await
            .context("Optimizer direct probe shutdown failed")?;
        let mut echoed = vec![0_u8; payload.len()];
        tokio::time::timeout(timeout, stream.read_exact(&mut echoed))
            .await
            .map_err(|_| anyhow::anyhow!("Optimizer direct echo timed out"))?
            .context("Optimizer direct probe read failed")?;
        if echoed != payload {
            bail!("Optimizer direct echo did not match the probe payload");
        }
        Ok(())
    };
    let checks = async { tokio::try_join!(dns, direct).map(|_| ()) };
    tokio::time::timeout(deadline, checks)
        .await
        .map_err(|_| anyhow::anyhow!("Optimizer readiness check timed out"))??;
    Ok(())
}

pub(crate) async fn check_transport_endpoint(
    address: SocketAddr,
    outbound: Option<&OutboundConfig>,
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, async {
        if let Some(config) = outbound.filter(|config| config.uses_quic()) {
            config
                .check_quic()
                .await
                .context("VPN server did not complete a verified QUIC handshake")?;
        } else {
            ordonnanz_transport::dial(
                address,
                ordonnanz_transport::TcpOptions {
                    mark: outbound.and_then(OutboundConfig::mark),
                    ..ordonnanz_transport::TcpOptions::default()
                },
            )
            .await
            .context("VPN server did not accept a TCP connection")?;
        }
        Ok(())
    })
    .await
    .context("VPN server connection timed out")?
}

const FLOW_STOPPED: &str = "Tunnel packet processing stopped during startup";

fn check_handoff<T>(
    flow: &JoinHandle<T>,
    stop: Option<&tokio::sync::watch::Receiver<()>>,
) -> Result<()> {
    if stop.is_some_and(|stop| stop.has_changed().unwrap_or(true)) {
        bail!("Connection cancelled");
    }
    if flow.is_finished() {
        bail!(FLOW_STOPPED);
    }
    Ok(())
}

async fn monitor_startup<T>(
    flow: &mut JoinHandle<T>,
    checks: impl std::future::Future<Output = Result<ProbeEvidence>>,
) -> Result<ProbeEvidence> {
    tokio::select! {
        biased;
        _ = flow => bail!(FLOW_STOPPED),
        result = checks => result,
    }
}

async fn until_stopped<T>(
    stop: Option<tokio::sync::watch::Receiver<()>>,
    probes: impl std::future::Future<Output = T>,
) -> Option<T> {
    let Some(mut stop) = stop else {
        return Some(probes.await);
    };
    tokio::select! {
        biased;
        _ = stop.changed() => None,
        evidence = probes => Some(evidence),
    }
}

const TUN_CANARY_BYTES: usize = 1400;
const WINDOWS_CANARY_RETRY_DELAY: Duration = Duration::from_millis(250);

fn canary_failure(kind: ErrorKind) -> (&'static str, bool) {
    match kind {
        ErrorKind::TimedOut => ("timed out waiting for the echo", true),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
            ("TCP connection closed during the exchange", true)
        }
        ErrorKind::UnexpectedEof => ("TCP connection closed before the full echo arrived", true),
        ErrorKind::ConnectionRefused => ("TCP connection refused", true),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
            ("TCP echo target unreachable", true)
        }
        ErrorKind::InvalidData => ("reply did not match the probe payload", false),
        _ => ("TCP socket error during the exchange", false),
    }
}

async fn verify_windows_canary(
    server: SocketAddr,
    timeout: Duration,
) -> Result<usize, &'static str> {
    let exchange = async {
        match canary_transfer_async(server, TUN_CANARY_BYTES).await {
            Ok(bytes) => Ok(bytes),
            Err(error) => {
                let (reason, retry) = canary_failure(error.kind());
                if !retry {
                    return Err(reason);
                }
                tokio::time::sleep(WINDOWS_CANARY_RETRY_DELAY).await;
                canary_transfer_async(server, TUN_CANARY_BYTES)
                    .await
                    .map_err(|error| canary_failure(error.kind()).0)
            }
        }
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .unwrap_or(Err("timed out during the TCP echo exchange"))
}

/// Collect DNS, STUN and canary probes concurrently with one shared timeout window.
pub(crate) async fn collect_probes(
    args: &UpArgs,
    outbound: Option<&OutboundConfig>,
    local_dns_port: Option<u16>,
) -> ProbeEvidence {
    let timeout = Duration::from_secs(args.probe_timeout_secs);

    let dns_probe = async {
        if let Some(port) = local_dns_port {
            return match check_local_dns(port, &args.canary_domain, timeout).await {
                Ok(()) => (Some(Ipv4Addr::LOCALHOST.into()), None),
                Err(error) => {
                    eprintln!("ordonnanzd: captured DNS probe failed: {error}");
                    (None, Some(error.to_string()))
                }
            };
        }
        match args.probe_dns {
            Some(server) => {
                let domain = args.canary_domain.clone();
                match tokio::task::spawn_blocking(move || dns_query_a(server, &domain, timeout))
                    .await
                {
                    Ok(Ok(observation)) => {
                        println!("ordonnanzd: dns answered by {}", observation.source);
                        (Some(observation.source.ip()), None)
                    }
                    Ok(Err(error)) => {
                        eprintln!("ordonnanzd: dns probe failed: {error}");
                        (None, Some(error.to_string()))
                    }
                    Err(error) => {
                        eprintln!("ordonnanzd: dns probe task failed: {error}");
                        (None, Some(format!("DNS probe task failed: {error}")))
                    }
                }
            }
            None => (None, Some("no DNS probe target configured".to_string())),
        }
    };

    let stun_probe = async {
        match args.probe_stun {
            Some(server) => {
                let result = if let Some(config) = outbound {
                    stun_binding_through_outbound(config, server, timeout).await
                } else {
                    tokio::task::spawn_blocking(move || stun_binding(server, timeout))
                        .await
                        .unwrap_or_else(|error| {
                            Err(std::io::Error::other(format!(
                                "stun probe task failed: {error}"
                            )))
                        })
                };
                match result {
                    Ok(observation) => {
                        println!("ordonnanzd: stun observed {}", observation.mapped);
                        (Some(observation.mapped.ip()), None)
                    }
                    Err(error) => {
                        eprintln!("ordonnanzd: stun probe failed: {error}");
                        (None, Some(error.to_string()))
                    }
                }
            }
            None => (None, Some("no STUN probe target configured".to_string())),
        }
    };

    let canary_probe = async {
        match args.probe_canary {
            Some(server) if cfg!(windows) && local_dns_port.is_some() => {
                match verify_windows_canary(server, timeout).await {
                    Ok(bytes) => {
                        println!("ordonnanzd: canary echoed {bytes} bytes");
                        (true, None)
                    }
                    Err(reason) => {
                        eprintln!("ordonnanzd: canary probe failed: {reason}");
                        (false, Some(reason.to_string()))
                    }
                }
            }
            Some(server) => {
                match tokio::task::spawn_blocking(move || {
                    canary_transfer(server, TUN_CANARY_BYTES, timeout)
                })
                .await
                {
                    Ok(Ok(bytes)) => {
                        println!("ordonnanzd: canary echoed {bytes} bytes");
                        (true, None)
                    }
                    Ok(Err(error)) => {
                        eprintln!("ordonnanzd: canary probe failed: {error}");
                        (false, Some(error.to_string()))
                    }
                    Err(error) => {
                        eprintln!("ordonnanzd: canary probe task failed: {error}");
                        (false, Some(format!("canary probe task failed: {error}")))
                    }
                }
            }
            None => (
                false,
                Some("no TCP echo probe target configured".to_string()),
            ),
        }
    };

    let ((resolver, dns_failure), (stun_observed, stun_failure), (canary_verified, canary_failure)) =
        tokio::join!(dns_probe, stun_probe, canary_probe);
    ProbeEvidence {
        resolver,
        stun_observed,
        canary_verified,
        dns_failure,
        stun_failure,
        canary_failure,
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn windows_canary_retries_when_the_first_connection_closes_early() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut payload = [0; TUN_CANARY_BYTES];
            let (mut first, _) = listener.accept().await.unwrap();
            first.read_exact(&mut payload).await.unwrap();
            first.shutdown().await.unwrap();
            drop(first);

            let (mut second, _) = listener.accept().await.unwrap();
            second.read_exact(&mut payload).await.unwrap();
            second.write_all(&payload).await.unwrap();
        });

        assert_eq!(
            verify_windows_canary(address, Duration::from_secs(2)).await,
            Ok(TUN_CANARY_BYTES)
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn windows_canary_reports_a_mismatched_echo() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut payload = [0; TUN_CANARY_BYTES];
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_exact(&mut payload).await.unwrap();
            payload[0] ^= 1;
            stream.write_all(&payload).await.unwrap();
        });

        let failure = verify_windows_canary(address, Duration::from_secs(2))
            .await
            .unwrap_err();
        let summary = SessionProbeFailure {
            failed: vec![],
            inconclusive: vec!["LI-13"],
            dns_failure: None,
            stun_failure: None,
            canary_failure: Some(failure.to_string()),
            strict: true,
        };
        assert!(summary.to_string().ends_with(
            "inconclusive invariants: [LI-13]; torn down; LI-13 TCP echo: reply did not match the probe payload"
        ));
        server.await.unwrap();
    }

    #[test]
    fn probe_failure_summary_and_logs_include_every_probe_reason() {
        let evidence = ProbeEvidence {
            resolver: None,
            stun_observed: None,
            canary_verified: false,
            dns_failure: Some("tunnel DNS check timed out".to_string()),
            stun_failure: Some("tunnel STUN probe timed out".to_string()),
            canary_failure: Some("TCP connection closed during the exchange".to_string()),
        };
        let messages = evidence.log_messages();
        assert_eq!(
            messages,
            vec![
                (
                    "warn",
                    "probe DNS failed: tunnel DNS check timed out".to_string()
                ),
                (
                    "warn",
                    "probe STUN failed: tunnel STUN probe timed out".to_string()
                ),
                (
                    "warn",
                    "probe TCP echo failed: TCP connection closed during the exchange".to_string()
                ),
            ]
        );
        let summary = SessionProbeFailure {
            failed: vec![],
            inconclusive: vec!["LI-4", "LI-11", "LI-13"],
            dns_failure: evidence.dns_failure.clone(),
            stun_failure: evidence.stun_failure.clone(),
            canary_failure: evidence.canary_failure.clone(),
            strict: true,
        };
        let rendered = summary.to_string();
        assert!(rendered.contains("LI-4 DNS: tunnel DNS check timed out"));
        assert!(rendered.contains("LI-11 STUN: tunnel STUN probe timed out"));
        assert!(rendered.contains("LI-13 TCP echo: TCP connection closed during the exchange"));

        let healthy = ProbeEvidence {
            resolver: Some(Ipv4Addr::LOCALHOST.into()),
            stun_observed: Some("198.51.100.7".parse().expect("address")),
            canary_verified: true,
            dns_failure: None,
            stun_failure: None,
            canary_failure: None,
        };
        let messages = healthy.log_messages();
        assert_eq!(
            messages
                .iter()
                .filter(|(level, _)| *level == "info")
                .count(),
            3
        );
        assert!(
            messages
                .iter()
                .any(|(_, message)| message.contains("probe DNS passed"))
        );
        assert!(
            messages
                .iter()
                .any(|(_, message)| message.contains("probe STUN observed egress"))
        );
        assert!(
            messages
                .iter()
                .any(|(_, message)| message.contains("probe TCP echo passed"))
        );
    }

    #[tokio::test]
    async fn packet_loop_exit_interrupts_pending_checks() {
        let mut flow = tokio::spawn(async {});
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            monitor_startup(&mut flow, std::future::pending()),
        )
        .await
        .expect("startup must stop before the probe timeout");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("packet processing stopped")
        );
    }

    #[tokio::test]
    async fn handoff_rechecks_cancellation_and_packet_loop_after_readback() {
        let (sender, stop) = tokio::sync::watch::channel(());
        let mut flow = tokio::spawn(std::future::pending::<()>());
        check_handoff(&flow, Some(&stop)).unwrap();
        sender.send_replace(());
        assert_eq!(
            check_handoff(&flow, Some(&stop)).unwrap_err().to_string(),
            "Connection cancelled"
        );
        flow.abort();
        assert!((&mut flow).await.unwrap_err().is_cancelled());
        assert_eq!(
            check_handoff(&flow, None).unwrap_err().to_string(),
            FLOW_STOPPED
        );
    }

    #[tokio::test]
    async fn successful_checks_leave_packet_processing_running() {
        let mut flow = tokio::spawn(std::future::pending::<()>());
        monitor_startup(&mut flow, async { Ok(ProbeEvidence::default()) })
            .await
            .expect("live flow");
        assert!(!flow.is_finished());
        flow.abort();
    }

    #[tokio::test]
    async fn tun_readiness_requires_both_server_and_resolver_and_can_be_cancelled() {
        use ordonnanz_testkit::probe_servers::DnsServer;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("server");
        let address = listener.local_addr().expect("address");
        let timeout = Duration::from_secs(2);
        let answers = vec![std::net::Ipv4Addr::new(203, 0, 113, 9)];
        let dns = DnsServer::start(answers.clone()).expect("dns");
        check_tun_ready(
            address,
            None,
            dns.address().port(),
            "ready.example",
            timeout,
            &|_| {},
        )
        .await
        .expect("ready");
        let empty = DnsServer::start(Vec::new()).expect("dns");
        assert!(
            check_tun_ready(
                address,
                None,
                empty.address().port(),
                "ready.example",
                timeout,
                &|_| {}
            )
            .await
            .is_err()
        );

        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent");
        let (sender, stop) = tokio::sync::watch::channel(());
        let progress = |stage| {
            assert_eq!(stage, "dns_reply");
            sender.send_replace(());
        };
        let pending = check_tun_ready(
            address,
            None,
            silent.local_addr().expect("port").port(),
            "ready.example",
            timeout,
            &progress,
        );
        assert!(
            tokio::time::timeout(timeout, until_stopped(Some(stop), pending))
                .await
                .expect("cancel promptly")
                .is_none()
        );
        drop(listener);
        let dns = DnsServer::start(answers).expect("dns");
        assert!(
            check_tun_ready(
                address,
                None,
                dns.address().port(),
                "ready.example",
                timeout,
                &|_| {}
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn cancellation_interrupts_pending_probes_without_cancelling_the_next_session() {
        let (sender, stop) = tokio::sync::watch::channel(());
        let pending = until_stopped(Some(stop), std::future::pending::<()>());
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("pending probe finished early"),
            _ = tokio::task::yield_now() => {}
        }
        sender.send_replace(());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            until_stopped(Some(sender.subscribe()), async { 7 }).await,
            Some(7)
        );
    }
}
