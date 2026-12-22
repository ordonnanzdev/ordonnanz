//! Shared desktop tunnel-session lifecycle for the Linux, Windows and macOS daemon drivers.
//!
//! Invariants: profile validation, runtime/DNS/resolver construction, flow-loop spawn,
//! probes, watcher and teardown live here; platform modules keep device acquisition,
//! privileged helper calls, route/firewall/DNS operations and platform-specific direct-egress
//! binding/permit. Any probe or setup failure tears the platform session down instead of
//! returning a half-open tunnel, and the flow loop only reports connected after the shared
//! leak invariants pass under the platform's policy.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::connector::OutboundConfig;
use ordonnanz_client_core::dns_server::{LocalResolver, ResolutionObserver};
use ordonnanz_client_core::handoff::FlowHandoff;
use ordonnanz_client_core::netstack::{NetstackConfig, run_flow_loop, run_flow_loop_with_observer};
use ordonnanz_client_core::platform::{Family, Ipv6Policy, PlatformState};
use ordonnanz_client_core::probes::{
    canary_transfer, dns_query_a, stun_binding, stun_binding_through_outbound,
};
use ordonnanz_client_core::tun::TunDevice;
use ordonnanz_client_core::{FlowObserver, Runtime, RuntimeSnapshot, evaluate};
use ordonnanz_config::RouteConfig;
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
    /// results (Linux behavior).
    CollectAndStrict,
}

/// One validated profile revision shared by the daemon and the platform tunnel.
pub(crate) struct PreparedSession {
    /// Report a bounded, non-sensitive operation name to the current connection attempt.
    pub(crate) report: Box<dyn Fn(&'static str) + Send + Sync>,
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
}

/// Options passed by a platform wrapper into the shared session orchestration.
pub(crate) struct SessionOptions {
    pub(crate) observer: Option<Arc<dyn FlowObserver>>,
    pub(crate) prepared: Option<PreparedSession>,
    pub(crate) route_overlay: Option<RouteConfig>,
    pub(crate) rule_sets_dir: Option<PathBuf>,
    pub(crate) report_proxy_readback: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) linux_networkmanager_connectivity_workaround: bool,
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
}

/// DNS upstream and direct-DNS permit targets supplied by a platform adapter.
pub(crate) struct SessionDns {
    pub(crate) upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
    pub(crate) direct_dns: Vec<SocketAddr>,
}

/// Probe observations collected by the shared session.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ProbeEvidence {
    pub(crate) resolver: Option<IpAddr>,
    pub(crate) stun_observed: Option<IpAddr>,
    pub(crate) canary_verified: bool,
}

/// Typed probe-gate failure returned by [`start_session`].
#[derive(Debug)]
pub(crate) struct SessionProbeFailure {
    pub(crate) failed: Vec<&'static str>,
    pub(crate) inconclusive: Vec<&'static str>,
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
            )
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

/// Platform-specific pieces of a desktop tunnel session.
pub(crate) trait SessionPlatform: Sized + Send + 'static {
    /// TUN device type returned by the privileged bring-up path.
    type Device: TunDevice + 'static;

    /// Linux routing mark applied to profile transport sockets, if any.
    fn profile_mark() -> Option<u32>;

    /// Probe policy for this platform's session bring-up.
    fn probe_mode() -> SessionProbeMode;

    /// Snapshot platform state that must exist before routes or helper calls change.
    fn prepare(args: &UpArgs, options: &SessionOptions) -> Result<Self>;

    /// Build the platform DNS upstream and direct-DNS permit list.
    fn prepare_dns(
        &mut self,
        args: &UpArgs,
        profile_dns: &PipelineConfig,
        outbound: &OutboundConfig,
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
}

/// A running shared tunnel session bound to one platform adapter.
pub(crate) struct RunningTunnel<P: SessionPlatform> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) update: Option<Arc<crate::update_worker::Coordinator>>,
    platform: P,
    runtime: Option<tokio::runtime::Runtime>,
    flow_task: Option<JoinHandle<Result<(), ordonnanz_client_core::netstack::NetstackError>>>,
    watcher: Option<JoinHandle<()>>,
    observer_task: Option<JoinHandle<()>>,
    resolver: Option<LocalResolver>,
    upstream: Option<Arc<dyn ordonnanz_dns::Upstream + Send + Sync>>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    flow_failure: Arc<Mutex<Option<String>>>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    permit_server: SocketAddr,
}

impl<P: SessionPlatform> RunningTunnel<P> {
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
    pub(crate) fn permit_server(&self) -> SocketAddr {
        self.permit_server
    }

    /// The active platform DNS upstream, used by the control DNS test query so the query
    /// follows the same local/remote split path as live TUN traffic.
    #[allow(dead_code)]
    pub(crate) fn dns_upstream(&self) -> Option<Arc<dyn ordonnanz_dns::Upstream + Send + Sync>> {
        self.upstream.clone()
    }

    /// Tear the tunnel down, abort its tasks and restore machine state through the platform.
    pub(crate) fn stop(mut self) {
        if let Some(handle) = self.flow_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.watcher.take() {
            handle.abort();
        }
        if let Some(handle) = self.observer_task.take() {
            handle.abort();
        }
        self.platform.teardown();
        self.resolver.take();
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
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
    let path = args
        .profile
        .clone()
        .context("serve tunnel mode requires a profile file")?;
    let PreparedSession {
        report: progress,
        #[cfg(target_os = "macos")]
        dns_timeout,
        netstack,
        outbound_tag,
        dns,
        runtime: runtime_state,
    } = match options.prepared.take() {
        Some(session) => session,
        None => {
            let DaemonProfile {
                outbound_tag,
                outbounds,
                balancers,
                observatory,
                dns,
                router,
                ..
            } = load_profile_with_options_and_dns(
                &path,
                P::profile_mark(),
                options.route_overlay.as_ref(),
                options.rule_sets_dir.as_deref(),
                &options.dns_preferences,
                false,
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
                #[cfg(target_os = "macos")]
                dns_timeout: Duration::from_secs(args.probe_timeout_secs.max(1)),
                netstack: NetstackConfig::default(),
                runtime,
                outbound_tag,
                dns,
            }
        }
    };
    let snapshot = runtime_state.snapshot();
    if !cfg!(any(target_os = "linux", target_os = "macos"))
        && (snapshot.outbound_count() > 1
            || snapshot.has_balancers()
            || snapshot.observatory().is_some())
    {
        bail!("this tunnel driver cannot activate the profile's outbound routing");
    }
    progress("server");
    let endpoints = TunnelEndpoints::resolve(&snapshot, &outbound_tag, args.server.as_deref())?;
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
    let mut platform = P::prepare(args, &options)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("cannot start the tunnel runtime")?;
    #[cfg(not(target_os = "macos"))]
    let dns_timeout = Duration::from_secs(args.probe_timeout_secs.max(5));
    progress("resolver");
    let session_dns = match platform.prepare_dns(
        args,
        &dns,
        &outbound,
        &runtime_state,
        runtime.handle(),
        dns_timeout,
    ) {
        Ok(dns) => dns,
        Err(error) => {
            platform.teardown();
            runtime.shutdown_background();
            return Err(error);
        }
    };
    if options
        .stop
        .as_ref()
        .is_some_and(|stop| stop.has_changed().unwrap_or(true))
    {
        platform.teardown();
        runtime.shutdown_background();
        bail!("Connection cancelled");
    }
    let domain_cache = Arc::new(DomainCache::default());
    let cache_for_resolver = Arc::clone(&domain_cache);
    let resolution_observer: ResolutionObserver = Arc::new(move |domain, answers| {
        cache_for_resolver.record(domain, answers);
    });
    let entered = runtime.enter();
    let control_upstream = Arc::clone(&session_dns.upstream);
    let resolver =
        match platform.spawn_resolver(&runtime_state, session_dns.upstream, resolution_observer) {
            Ok(resolver) => resolver,
            Err(error) => {
                drop(entered);
                platform.teardown();
                runtime.shutdown_background();
                return Err(error.context("cannot bind the local DNS resolver"));
            }
        };
    drop(entered);
    let redirect_port = resolver.port();
    progress("routes");
    let tun = match platform.connect_with_transport_permits(
        args,
        &options,
        &endpoints.permits(),
        Some(redirect_port),
        &session_dns.direct_dns,
    ) {
        Ok(tun) => tun,
        Err(error) => {
            platform.teardown();
            drop(resolver);
            runtime.shutdown_background();
            return Err(error);
        }
    };
    if let Err(error) = platform.post_bring_up(args, &tun) {
        platform.teardown();
        drop(tun);
        drop(resolver);
        runtime.shutdown_background();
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
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut update = None;
    let (mut flow_task, watcher) = runtime.block_on(async {
        let watcher = spawn_profile_watcher_with_options(
            Arc::clone(&runtime_state),
            path.clone(),
            watcher_mark,
            Duration::from_millis(250),
            watcher_overlay,
            watcher_rule_sets,
            watcher_dns_preferences,
        );
        let worker = Arc::new(RoutedFlowDialer::new(
            Arc::clone(&runtime_state),
            Arc::clone(&domain_cache),
            direct_egress,
        ));
        let dialer = Arc::new(FlowHandoff::new(worker.clone()));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let (Some(canary), Ok(executable)) = (args.probe_canary, std::env::current_exe()) {
            update = Some(crate::update_worker::Coordinator::new(
                dialer.clone(),
                worker,
                executable,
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
        match probe_mode {
            SessionProbeMode::CollectAndStrict => {
                progress("probes");
                Ok(collect_probes(args, Some(&outbound)).await)
            }
            SessionProbeMode::CheckResolver => {
                progress("readiness");
                check_tun_ready(
                    permit_server,
                    Some(&outbound),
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
            progress("invariants");
            let proxy_override = platform.proxy_override(options.report_proxy_readback);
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
            let strict = probe_mode == SessionProbeMode::CollectAndStrict;
            if !failed.is_empty() || (strict && !inconclusive.is_empty()) {
                Err(anyhow::Error::new(SessionProbeFailure {
                    failed,
                    inconclusive,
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
        platform.teardown();
        drop(resolver);
        runtime.shutdown_background();
        return Err(error);
    }
    Ok(RunningTunnel {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        update,
        platform,
        runtime: Some(runtime),
        flow_task: Some(flow_task),
        watcher: Some(watcher),
        observer_task: Some(observer_task),
        resolver: Some(resolver),
        upstream: Some(control_upstream),
        flow_failure,
        permit_server,
    })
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
    ) -> Result<Self> {
        let primary_config = snapshot
            .outbound(primary_tag)
            .context("primary transport is missing from the profile")?;
        let primary = resolve_outbound_server(primary_config)?;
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
                    *entry.insert(resolve_outbound_server(config)?)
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
        let plan = TunnelEndpoints::resolve(&snapshot, "primary", Some("192.0.2.10:443"))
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

        let error = TunnelEndpoints::resolve(&snapshot, "primary", Some("192.0.2.10:8443"))
            .expect_err("mismatched override");
        assert!(error.to_string().contains("--server does not match"));
    }

    #[test]
    fn refuses_to_return_a_partial_plan() {
        let runtime = runtime(&[("primary", "192.0.2.10", 443), ("incomplete", "", 0)]);
        let snapshot = runtime.snapshot();

        assert!(TunnelEndpoints::resolve(&snapshot, "primary", None).is_err());
        assert!(TunnelEndpoints::resolve(&snapshot, "missing", None).is_err());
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
            tokio::net::TcpStream::connect(address)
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

/// Collect DNS, STUN and canary probes concurrently with one shared timeout window.
pub(crate) async fn collect_probes(
    args: &UpArgs,
    outbound: Option<&OutboundConfig>,
) -> ProbeEvidence {
    let timeout = Duration::from_secs(args.probe_timeout_secs);

    let dns_probe = async {
        match args.probe_dns {
            Some(server) => {
                let domain = args.canary_domain.clone();
                match tokio::task::spawn_blocking(move || dns_query_a(server, &domain, timeout))
                    .await
                {
                    Ok(Ok(observation)) => {
                        println!("ordonnanzd: dns answered by {}", observation.source);
                        Some(observation.source.ip())
                    }
                    Ok(Err(error)) => {
                        eprintln!("ordonnanzd: dns probe failed: {error}");
                        None
                    }
                    Err(error) => {
                        eprintln!("ordonnanzd: dns probe task failed: {error}");
                        None
                    }
                }
            }
            None => None,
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
                        Some(observation.mapped.ip())
                    }
                    Err(error) => {
                        eprintln!("ordonnanzd: stun probe failed: {error}");
                        None
                    }
                }
            }
            None => None,
        }
    };

    let canary_probe = async {
        match args.probe_canary {
            Some(server) => {
                match tokio::task::spawn_blocking(move || canary_transfer(server, 1400, timeout))
                    .await
                {
                    Ok(Ok(bytes)) => {
                        println!("ordonnanzd: canary echoed {bytes} bytes");
                        true
                    }
                    Ok(Err(error)) => {
                        eprintln!("ordonnanzd: canary probe failed: {error}");
                        false
                    }
                    Err(error) => {
                        eprintln!("ordonnanzd: canary probe task failed: {error}");
                        false
                    }
                }
            }
            None => false,
        }
    };

    let (resolver, stun_observed, canary_verified) =
        tokio::join!(dns_probe, stun_probe, canary_probe);
    ProbeEvidence {
        resolver,
        stun_observed,
        canary_verified,
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;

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
