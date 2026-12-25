//! Route-aware flow dialer for the daemon TUN data path.
//!
//! Invariants: every new TCP/UDP flow takes one runtime snapshot and follows that
//! generation's router decision; direct destinations are dialed outside VLESS through the
//! physical interface after a helper permit, reject decisions fail closed, and any other
//! outbound tag uses its pinned VLESS connector from the same snapshot. A bounded DNS answer cache maps destination
//! addresses back to recently resolved hostnames so domain rules (geosite/bypass lists) also
//! apply to IP-only TUN packets.

pub(crate) use ordonnanz_client_core::domain_cache::DomainCache;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{AsRawFd as _, RawFd as RawSocket};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket as _, RawSocket};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Duration;

use ordonnanz_client_core::connector::{
    OutboundConfig, connect_outbound, connect_outbound_udp, connect_pooled,
};
use ordonnanz_client_core::datagrams::{DatagramHalves, DatagramReceiver, DatagramSender};
use ordonnanz_client_core::flows::{AppRouteHint, AppRoutePolicy};
use ordonnanz_client_core::netstack::FlowDialer;
use ordonnanz_client_core::outbound::{OutboundError, OutboundIo, XhttpPool};
use ordonnanz_client_core::tun::BoxFuture;
use ordonnanz_client_core::{FlowKey, FlowObserver, FlowRouteInfo, Runtime, RuntimeSnapshot};
use ordonnanz_config::{DIRECT_OUTBOUND, REJECT_OUTBOUND};
use ordonnanz_core::{Host, Target};
use ordonnanz_route::{Network, Query};
use tokio::net::{TcpSocket, UdpSocket};

pub(crate) mod downloads;

/// Number of fresh-source-port attempts for a direct TCP connection.
const DIRECT_TCP_ATTEMPTS: usize = 3;
/// Per-attempt bound so a stale remote tuple is retried instead of hanging.
const DIRECT_TCP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// Compute one route decision and the metadata captured at decision time.
fn route_decision(
    snapshot: &RuntimeSnapshot,
    domains: &DomainCache,
    target: &Target,
    network: Network,
) -> (String, FlowRouteInfo) {
    let (ip, domain) = match &target.host {
        Host::Domain(domain) => (None, Some(domain.clone())),
        Host::Ipv4(address) => {
            let ip = IpAddr::V4(*address);
            (Some(ip), domains.lookup(ip))
        }
        Host::Ipv6(address) => {
            let ip = IpAddr::V6(*address);
            (Some(ip), domains.lookup(ip))
        }
    };
    let query = Query {
        domain: domain.as_deref(),
        ip,
        port: target.port,
        network,
        process: None,
        protocol: None,
    };
    crate::local_proxy::base_connection_route(snapshot, &query, domain.as_deref())
}

fn reject_error() -> OutboundError {
    OutboundError::Io(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "destination rejected by routing policy",
    ))
}

/// Platform-specific direct-bypass egress: helper permit plus physical socket binding.
pub(crate) trait DirectEgress: Send + Sync {
    /// Permit a direct socket to connect to `destination` through the physical side.
    fn allow_direct(&self, destination: SocketAddr) -> Result<(), OutboundError>;

    /// Permit only this reserved socket through macOS PF for one profile test.
    #[cfg(target_os = "macos")]
    fn allow_test_socket(
        &self,
        socket: std::os::fd::OwnedFd,
        source_port: u16,
        destination: SocketAddr,
        udp: bool,
    ) -> io::Result<crate::driver_macos::TestSocketPermit>;

    /// Permit only this reserved socket through Windows WFP for one profile test.
    #[cfg(target_os = "windows")]
    fn allow_test_socket(
        &self,
        socket: std::os::windows::io::OwnedSocket,
        source_port: u16,
        destination: SocketAddr,
        udp: bool,
    ) -> io::Result<crate::driver_windows::TestSocketPermit>;

    /// Resolve the physical interface a direct socket must be bound to.
    fn interface(&self) -> io::Result<String>;

    /// Bind a direct socket descriptor to the resolved physical interface.
    fn bind_socket(
        &self,
        socket: RawSocket,
        address: SocketAddr,
        interface: &str,
    ) -> io::Result<()>;
}

/// Flow dialer that follows the runtime router for every TCP and UDP flow.
#[derive(Clone)]
pub(crate) struct RoutedFlowDialer {
    pool: XhttpPool,
    pub(crate) downloads: Arc<downloads::Advisor>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    worker: Option<Arc<crate::update_worker::Worker>>,
    runtime: Arc<Runtime>,
    domains: Arc<DomainCache>,
    direct_egress: Option<Arc<dyn DirectEgress>>,
}

impl RoutedFlowDialer {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn generation(&self, worker: Arc<crate::update_worker::Worker>) -> Self {
        Self {
            pool: Default::default(),
            worker: Some(worker),
            ..self.clone()
        }
    }

    /// Build a routed dialer sharing the daemon's hot-swappable runtime.
    pub(crate) fn new(
        runtime: Arc<Runtime>,
        domains: Arc<DomainCache>,
        direct_egress: Option<Arc<dyn DirectEgress>>,
    ) -> Self {
        Self {
            pool: Default::default(),
            downloads: Default::default(),
            runtime,
            domains,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            worker: None,
            direct_egress,
        }
    }
}

async fn dial_selected(
    pool: Option<(XhttpPool, u64)>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))] worker: Option<
        Arc<crate::update_worker::Worker>,
    >,
    config: Option<OutboundConfig>,
    direct_egress: Option<Arc<dyn DirectEgress>>,
    target: Target,
    outbound: String,
) -> Result<Box<dyn OutboundIo>, OutboundError> {
    if outbound == DIRECT_OUTBOUND {
        let addresses = resolve_target_addresses(&target)
            .await
            .map_err(OutboundError::Io)?;
        let mut last_error = None;
        for address in addresses {
            let (egress, physical_interface) =
                prepare_direct_connection(direct_egress.clone(), address).await?;
            match connect_direct_tcp(address, &egress, &physical_interface).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        return Err(OutboundError::Io(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "direct destination resolved to no address",
            )
        })));
    }
    if outbound == REJECT_OUTBOUND {
        return Err(reject_error());
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(worker) = worker.as_ref().and_then(|worker| worker.ready()) {
        let stream = worker
            .open(
                config.ok_or_else(missing_connector)?,
                target,
                false,
                pool.map(|(_, generation)| (generation, outbound)),
            )
            .await?;
        return Ok(Box::new(stream));
    }
    let config = config.ok_or_else(missing_connector)?;
    if let Some((pool, generation)) = pool {
        return connect_pooled(&config, target, &pool, generation, &outbound).await;
    }
    connect_outbound(&config, target).await
}

async fn open_datagram_selected(
    #[cfg(any(target_os = "linux", target_os = "macos", windows))] worker: Option<
        Arc<crate::update_worker::Worker>,
    >,
    config: Option<OutboundConfig>,
    direct_egress: Option<Arc<dyn DirectEgress>>,
    target: Target,
    outbound: String,
) -> Result<DatagramHalves, OutboundError> {
    if outbound == DIRECT_OUTBOUND {
        let addresses = resolve_target_addresses(&target)
            .await
            .map_err(OutboundError::Io)?;
        let mut last_error = None;
        for address in addresses {
            let (egress, physical_interface) =
                prepare_direct_connection(direct_egress.clone(), address).await?;
            match connect_direct_udp(address, &egress, &physical_interface).await {
                Ok(halves) => return Ok(halves),
                Err(error) => last_error = Some(error),
            }
        }
        return Err(OutboundError::Io(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "direct UDP destination resolved to no address",
            )
        })));
    }
    if outbound == REJECT_OUTBOUND {
        return Err(reject_error());
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(worker) = worker.as_ref().and_then(|worker| worker.ready()) {
        let stream = worker
            .open(config.ok_or_else(missing_connector)?, target, true, None)
            .await?;
        return Ok(crate::update_worker::datagrams(stream));
    }
    Ok(
        connect_outbound_udp(&config.ok_or_else(missing_connector)?, target)
            .await?
            .into_halves(),
    )
}

fn missing_connector() -> OutboundError {
    OutboundError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        "selected outbound has no connector",
    ))
}

impl FlowDialer for RoutedFlowDialer {
    fn cached_domain(&self, ip: IpAddr) -> Option<String> {
        self.domains.scheduling_hint(ip)
    }

    fn resolved_domain(&self, ip: IpAddr) -> Option<String> {
        self.domains.lookup(ip)
    }

    fn dial(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        let snapshot = self.runtime.snapshot();
        let (_, mut info) = route_decision(&snapshot, &self.domains, &target, Network::Tcp);
        crate::local_proxy::apply_ordinary_route(&snapshot, Network::Tcp, &mut info);
        let outbound = info.outbound;
        let config = snapshot.outbound(&outbound).cloned();
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let worker = self.worker.clone();
        let direct_egress = self.direct_egress.clone();
        let pool = Some((self.pool.clone(), snapshot.generation()));
        Box::pin(async move {
            dial_selected(
                pool,
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                worker,
                config,
                direct_egress,
                target,
                outbound,
            )
            .await
        })
    }

    fn dial_observed(
        &self,
        target: Target,
        flow_id: u64,
        key: &FlowKey,
        observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        let snapshot = self.runtime.snapshot();
        let pool = Some((self.pool.clone(), snapshot.generation()));
        let dialer = self.clone();
        let key = key.clone();
        let observer = observer.clone();
        Box::pin(async move {
            let (mut outbound, mut info) =
                route_decision(&snapshot, &dialer.domains, &target, Network::Tcp);
            let app_hint = app_route_policy(&observer, flow_id)
                .await
                .map(|policy| policy.hint_for(info.domain.as_deref(), key.destination.ip()))
                .unwrap_or(AppRouteHint::Inherit);
            if app_hint != AppRouteHint::Inherit {
                apply_app_route(&snapshot, &mut outbound, &mut info, app_hint);
                observer.decided(flow_id, &key, &info);
                let config = snapshot.outbound(&outbound).cloned();
                return dial_selected(
                    pool,
                    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                    dialer.worker.clone(),
                    config,
                    dialer.direct_egress,
                    target,
                    outbound,
                )
                .await;
            }
            let matches_ip = match target.host {
                Host::Ipv4(ip) => key.destination == SocketAddr::new(ip.into(), target.port),
                Host::Ipv6(ip) => key.destination == SocketAddr::new(ip.into(), target.port),
                Host::Domain(_) => false,
            };
            if matches_ip {
                if let Some((revision, name)) = dialer.download_route(&snapshot, &key, &info) {
                    let attempt = dial_selected(
                        None,
                        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                        None,
                        None,
                        dialer.direct_egress.clone(),
                        target.clone(),
                        DIRECT_OUTBOUND.into(),
                    );
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(3), attempt).await
                    {
                        info.outbound = name;
                        info.outcome = ordonnanz_client_core::FlowOutcome::Direct;
                        info.stage = "gaming-download".into();
                        info.balancer = None;
                        observer.decided(flow_id, &key, &info);
                        return Ok(stream);
                    }
                    dialer.downloads.failed(revision);
                }
            }
            let (outbound, config) = prepare_measured_route(
                snapshot,
                &dialer.domains,
                (outbound, info),
                Network::Tcp,
                flow_id,
                &key,
                &observer,
            )
            .await;
            dial_selected(
                pool,
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                dialer.worker,
                config,
                dialer.direct_egress,
                target,
                outbound,
            )
            .await
        })
    }

    fn open_datagram(
        &self,
        target: Target,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        let snapshot = self.runtime.snapshot();
        let (_, mut info) = route_decision(&snapshot, &self.domains, &target, Network::Udp);
        crate::local_proxy::apply_ordinary_route(&snapshot, Network::Udp, &mut info);
        let outbound = info.outbound;
        let config = snapshot.outbound(&outbound).cloned();
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let worker = self.worker.clone();
        let direct_egress = self.direct_egress.clone();
        Box::pin(async move {
            open_datagram_selected(
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                worker,
                config,
                direct_egress,
                target,
                outbound,
            )
            .await
        })
    }

    fn open_datagram_observed(
        &self,
        target: Target,
        flow_id: u64,
        key: &FlowKey,
        observer: &Arc<dyn FlowObserver>,
    ) -> BoxFuture<'static, Result<DatagramHalves, OutboundError>> {
        let snapshot = self.runtime.snapshot();
        let decision = route_decision(&snapshot, &self.domains, &target, Network::Udp);
        let selection = prepare_measured_route(
            snapshot,
            &self.domains,
            decision,
            Network::Udp,
            flow_id,
            key,
            observer,
        );

        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let worker = self.worker.clone();
        let direct_egress = self.direct_egress.clone();
        Box::pin(async move {
            let (outbound, config) = selection.await;
            open_datagram_selected(
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                worker,
                config,
                direct_egress,
                target,
                outbound,
            )
            .await
        })
    }
}

struct DirectDatagramSender {
    socket: Arc<UdpSocket>,
}

impl DatagramSender for DirectDatagramSender {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            self.socket
                .send(payload)
                .await
                .map(|_| ())
                .map_err(OutboundError::Io)
        })
    }
}

struct DirectDatagramReceiver {
    socket: Arc<UdpSocket>,
}

impl DatagramReceiver for DirectDatagramReceiver {
    fn recv_datagram<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<u8>, OutboundError>> {
        Box::pin(async move {
            let mut buffer = vec![0_u8; 65535];
            let read = self
                .socket
                .recv(&mut buffer)
                .await
                .map_err(OutboundError::Io)?;
            buffer.truncate(read);
            Ok(buffer)
        })
    }
}

async fn prepare_direct_connection(
    direct_egress: Option<Arc<dyn DirectEgress>>,
    address: SocketAddr,
) -> Result<(Arc<dyn DirectEgress>, String), OutboundError> {
    tokio::task::spawn_blocking(move || {
        let Some(egress) = direct_egress else {
            return Err(OutboundError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "direct route has no physical interface",
            )));
        };
        egress.allow_direct(address)?;
        let interface = egress.interface().map_err(OutboundError::Io)?;
        Ok((egress, interface))
    })
    .await
    .map_err(|error| OutboundError::Io(io::Error::other(error.to_string())))?
}

async fn resolve_target_addresses(target: &Target) -> io::Result<Vec<SocketAddr>> {
    match &target.host {
        Host::Ipv4(address) => Ok(vec![SocketAddr::new(IpAddr::V4(*address), target.port)]),
        Host::Ipv6(address) => Ok(vec![SocketAddr::new(IpAddr::V6(*address), target.port)]),
        Host::Domain(domain) => {
            let addresses: Vec<SocketAddr> =
                tokio::net::lookup_host((domain.as_str(), target.port))
                    .await?
                    .collect();
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "direct destination resolved to no address",
                ));
            }
            Ok(addresses)
        }
    }
}

async fn connect_direct_tcp(
    address: SocketAddr,
    egress: &Arc<dyn DirectEgress>,
    physical_interface: &str,
) -> io::Result<Box<dyn OutboundIo>> {
    let mut last_error = None;
    for _ in 0..DIRECT_TCP_ATTEMPTS {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(unix)]
        let handle = socket.as_raw_fd();
        #[cfg(windows)]
        let handle = socket.as_raw_socket();
        egress.bind_socket(handle, address, physical_interface)?;
        match tokio::time::timeout(DIRECT_TCP_ATTEMPT_TIMEOUT, socket.connect(address)).await {
            Ok(Ok(stream)) => return Ok(Box::new(stream)),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "direct TCP connection timed out",
                ));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("direct TCP connection to {address} failed"),
        )
    }))
}

async fn connect_direct_udp(
    address: SocketAddr,
    egress: &Arc<dyn DirectEgress>,
    physical_interface: &str,
) -> io::Result<DatagramHalves> {
    let bind = if address.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind).await?;
    #[cfg(unix)]
    let handle = socket.as_raw_fd();
    #[cfg(windows)]
    let handle = socket.as_raw_socket();
    egress.bind_socket(handle, address, physical_interface)?;
    socket.connect(address).await?;
    let socket = Arc::new(socket);
    Ok((
        Box::new(DirectDatagramSender {
            socket: Arc::clone(&socket),
        }),
        Box::new(DirectDatagramReceiver { socket }),
    ))
}

/// Wait briefly for socket attribution to resolve a custom app rule.
async fn app_route_policy(
    observer: &Arc<dyn FlowObserver>,
    flow_id: u64,
) -> Option<AppRoutePolicy> {
    let mut receiver = observer.app_route(flow_id)?;
    let pending = { receiver.borrow_and_update().is_none() };
    if pending {
        let _ = tokio::time::timeout(Duration::from_millis(5), receiver.changed()).await;
    }
    receiver.borrow().clone()
}

/// Apply an explicit user app route without changing the profile or DNS setup.
fn apply_app_route(
    snapshot: &RuntimeSnapshot,
    outbound: &mut String,
    info: &mut FlowRouteInfo,
    hint: AppRouteHint,
) {
    use ordonnanz_client_core::FlowOutcome;
    let chosen = match hint {
        AppRouteHint::Direct => Some(DIRECT_OUTBOUND.to_string()),
        AppRouteHint::Vpn => {
            if info.outcome == FlowOutcome::Proxy && snapshot.outbound(&info.outbound).is_some() {
                Some(info.outbound.clone())
            } else {
                let usable = |tag: &str| {
                    tag != DIRECT_OUTBOUND
                        && tag != REJECT_OUTBOUND
                        && snapshot.outbound(tag).is_some()
                };
                let final_tag = snapshot.router().final_outbound();
                if usable(final_tag) {
                    Some(final_tag.to_string())
                } else {
                    snapshot
                        .outbounds()
                        .find(|(tag, _)| usable(tag))
                        .map(|(tag, _)| tag.to_string())
                }
            }
        }
        AppRouteHint::Inherit => None,
    };
    let Some(chosen) = chosen else {
        return;
    };
    *outbound = chosen.clone();
    info.outbound = chosen;
    info.outcome = if info.outbound == DIRECT_OUTBOUND {
        FlowOutcome::Direct
    } else {
        FlowOutcome::Proxy
    };
    info.stage = "custom-app".into();
    info.rule = None;
    info.balancer = None;
}

fn prepare_measured_route(
    snapshot: Arc<RuntimeSnapshot>,
    domains: &DomainCache,
    decision: (String, FlowRouteInfo),
    network: Network,
    id: u64,
    key: &FlowKey,
    observer: &Arc<dyn FlowObserver>,
) -> BoxFuture<'static, (String, Option<OutboundConfig>)> {
    use ordonnanz_client_core::FlowOutcome;
    let (mut outbound, mut info) = decision;
    if cfg!(target_os = "windows")
        && info.outcome != FlowOutcome::Block
        && domains
            .scheduling_hint(key.destination.ip())
            .is_some_and(|host| observer.block_background(&host))
    {
        outbound = REJECT_OUTBOUND.to_owned();
        info.outcome = FlowOutcome::Block;
        info.stage = "gaming-background".into();
        info.balancer = None;
        info.outbound.clone_from(&outbound);
    }
    let Some((ordinary, game)) = crate::local_proxy::measured_choices(&snapshot, network, &info)
    else {
        observer.decided(id, key, &info);
        let config = snapshot.outbound(&outbound).cloned();
        return Box::pin(std::future::ready((outbound, config)));
    };
    let signal = observer.game_route(id);
    let observer = observer.clone();
    let key = key.clone();
    Box::pin(async move {
        let priority = if let Some(mut rx) = signal {
            // Attribution can change the exit only when the two choices differ.
            if ordinary != game && rx.borrow_and_update().is_none() {
                let _ = tokio::time::timeout(Duration::from_millis(5), rx.changed()).await;
            }
            *rx.borrow() == Some(true)
        } else {
            false
        };
        let chosen = if priority { game } else { ordinary };
        crate::local_proxy::apply_exit(&snapshot, &mut info, &chosen, priority);
        observer.decided(id, &key, &info);
        let config = snapshot.outbound(&chosen).cloned();
        (chosen, config)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_client_core::FlowOutcome;
    use ordonnanz_client_core::{FlowKey, FlowObserver, Transport};
    use ordonnanz_core::{Host, Target};
    use ordonnanz_dns::{Pipeline, PipelineConfig, Server};
    use ordonnanz_route::{Router, Rule};

    fn runtime() -> Runtime {
        let router = Router::compile(
            &[
                Rule::new("direct").with_suffixes(&["direct.example"]),
                Rule::new("reject").with_domains(&["tracker.blocked.invalid"]),
                Rule::new("direct").with_cidrs(&["10.0.0.0/8"]),
            ],
            "proxy",
        )
        .expect("compiles router");
        let dns = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "test".to_string(),
                address: "udp://127.0.0.1:53".to_string(),
                detour: None,
            }],
            final_server: Some("test".to_string()),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        Runtime::new(router, dns)
    }

    #[test]
    fn tunnel_balancer_routes_tcp_and_udp_and_records_the_group() {
        use ordonnanz_client_core::snapshot::BalancerActivity;
        use ordonnanz_route::balancer::{Balancer, Membership, Strategy};

        let members = vec!["first".to_string(), "second".to_string()];
        let group = Balancer::compile(
            &members,
            Membership::Members(&members),
            Strategy::RoundRobin,
            None,
        )
        .expect("group");
        let runtime = Runtime::with_balancers(
            Router::compile(&[], "exits").expect("router"),
            Pipeline::new(PipelineConfig::default()).expect("DNS"),
            Default::default(),
            [("exits".into(), group)].into(),
        );
        let snapshot = runtime.snapshot();
        let domains = DomainCache::default();
        let target = Target::new(Host::Domain("destination.example".into()), 443);
        for (network, member) in [(Network::Tcp, "first"), (Network::Udp, "second")] {
            let (outbound, info) = route_decision(&snapshot, &domains, &target, network);
            assert_eq!(outbound, member);
            let group = info.balancer.expect("group selection");
            assert_eq!(group.tag, "exits");
            assert_eq!(group.selection, BalancerActivity::Member(member.into()));
        }
        assert_eq!(
            snapshot.balancer_activity()["exits"],
            BalancerActivity::Member("second".into())
        );
        assert_eq!(
            snapshot
                .trace(&Query::domain("destination.example", 443, Network::Tcp))
                .decision
                .outbound,
            "exits"
        );
        assert_eq!(
            route_decision(&snapshot, &domains, &target, Network::Tcp).0,
            "first"
        );
    }

    #[test]
    fn route_outbound_uses_domain_cache_before_ip_rules() {
        let runtime = runtime();
        let domains = DomainCache::default();
        domains.record(
            "cdn.direct.example",
            &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
        );
        domains.record(
            "tracker.blocked.invalid",
            &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))],
        );
        domains.record(
            "shared.direct.example",
            &[IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))],
        );
        let direct_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let (outbound, direct) = route_decision(
            &runtime.snapshot(),
            &domains,
            &Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 10)), 443),
            Network::Tcp,
        );
        assert_eq!(outbound, "direct");
        assert_eq!(direct.outcome, FlowOutcome::Direct);
        assert_eq!(direct.outbound, "direct");
        assert_eq!(direct.rule, Some(0));
        assert_eq!(direct.stage, "domain");
        assert_eq!(direct.domain.as_deref(), Some("cdn.direct.example"));
        domains.record("other.example", &[direct_ip]);
        assert_eq!(
            direct.domain.as_deref(),
            Some("cdn.direct.example"),
            "decision metadata keeps the domain snapshot from decision time"
        );
        let (outbound, rejected) = route_decision(
            &runtime.snapshot(),
            &domains,
            &Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 11)), 443),
            Network::Tcp,
        );
        assert_eq!(outbound, "reject");
        assert_eq!(rejected.outcome, FlowOutcome::Block);
        assert_eq!(rejected.rule, Some(1));
        assert_eq!(rejected.stage, "domain");
        assert_eq!(rejected.domain.as_deref(), Some("tracker.blocked.invalid"));
        assert_eq!(
            route_decision(
                &runtime.snapshot(),
                &domains,
                &Target::new(Host::Ipv4(Ipv4Addr::new(10, 1, 2, 3)), 443),
                Network::Tcp,
            )
            .0,
            "direct"
        );
        let (outbound, proxy) = route_decision(
            &runtime.snapshot(),
            &domains,
            &Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 12)), 443),
            Network::Tcp,
        );
        assert_eq!(outbound, "proxy");
        assert_eq!(proxy.outcome, FlowOutcome::Proxy);
        assert_eq!(proxy.rule, None);
        assert_eq!(proxy.stage, "final");
        assert_eq!(proxy.domain, None);
    }

    #[derive(Default)]
    struct DecisionObserver {
        decisions: Mutex<Vec<FlowRouteInfo>>,
    }

    impl FlowObserver for DecisionObserver {
        fn gaming(&self, id: u64) -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
            Some(tokio::sync::watch::channel(Some(id == 42)).1)
        }
        fn opened(&self, _flow_id: u64, _key: &FlowKey) {}
        fn decided(&self, _flow_id: u64, _key: &FlowKey, route: &FlowRouteInfo) {
            self.decisions
                .lock()
                .expect("decisions lock")
                .push(route.clone());
        }
        fn closed(
            &self,
            _flow_id: u64,
            _key: &FlowKey,
            _bytes_up: u64,
            _bytes_down: u64,
            _reason: &str,
        ) {
        }
    }

    #[tokio::test]
    async fn gaming_and_ordinary_flows_choose_only_a_measured_member() {
        use ordonnanz_client_core::observatory::{ProbeRunner, ProbeSchedule};
        use ordonnanz_route::balancer::{Balancer, Membership, Strategy};
        let members = vec!["primary".to_owned(), "secondary".to_owned()];
        let group = Balancer::compile(
            &members,
            Membership::Members(&members),
            Strategy::RoundRobin,
            None,
        )
        .unwrap();
        let connectors = ["primary", "secondary", "outside"]
            .map(|tag| {
                (
                    tag.to_string(),
                    OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
                        udp_mode: Default::default(),
                        server: format!("{tag}.example"),
                        port: 443,
                        uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
                        flow: None,
                        encryption: Some("none".into()),
                        tls: None,
                        xhttp: None,
                        post_quantum: Default::default(),
                        mark: None,
                    }),
                )
            })
            .into();

        let runner = Arc::new(ProbeRunner::new(
            vec!["primary".into(), "secondary".into(), "outside".into()],
            ProbeSchedule {
                interval: Duration::from_millis(1),
                timeout: Duration::from_secs(2),
                concurrency: 3.try_into().unwrap(),
                window: 4.try_into().unwrap(),
                retain_samples: true,
            },
            |config| {
                Box::pin(async move {
                    let ms = match config.server() {
                        "primary.example" => 80,
                        "secondary.example" => 10,
                        _ => 0,
                    };
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    true
                })
            },
        ));
        let snapshot = Runtime::with_observatory(
            Router::compile(&[], "group").unwrap(),
            Pipeline::new(PipelineConfig::default()).unwrap(),
            connectors,
            [("group".into(), group)].into(),
            Some(runner.clone()),
        )
        .snapshot();
        let task = tokio::spawn({
            let snapshot = snapshot.clone();
            let runner = runner.clone();
            async move { runner.run(snapshot).await }
        });
        tokio::time::timeout(Duration::from_secs(4), async {
            while !runner
                .readings()
                .iter()
                .all(|r| r.samples.is_some_and(|s| s.total >= 3))
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        let observer: Arc<dyn FlowObserver> = Arc::new(DecisionObserver::default());
        let key = FlowKey::new(
            Transport::Tcp,
            "192.0.2.1:1000".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        );
        for (id, expected) in [(42, "secondary"), (1, "secondary"), (2, "secondary")] {
            let (tag, config) = prepare_measured_route(
                snapshot.clone(),
                &DomainCache::default(),
                route_decision(
                    &snapshot,
                    &DomainCache::default(),
                    &Target::new(Host::Domain("game.example".into()), 443),
                    Network::Tcp,
                ),
                Network::Tcp,
                id,
                &key,
                &observer,
            )
            .await;
            assert_eq!(tag, expected);
            assert_eq!(config.unwrap().server(), format!("{expected}.example"));
        }
    }

    #[test]
    fn routed_handoff_exposes_only_cached_scheduling_hints() {
        let domains = Arc::new(DomainCache::default());
        let dialer = Arc::new(RoutedFlowDialer::new(
            Arc::new(runtime()),
            domains.clone(),
            None,
        ));
        let handoff = ordonnanz_client_core::handoff::FlowHandoff::new(dialer);
        let ip = "203.0.113.1".parse().unwrap();
        assert_eq!(handoff.cached_domain(ip), None);
        domains.record("Media.Example.", &[ip]);
        assert_eq!(handoff.cached_domain(ip).as_deref(), Some("media.example"));
        domains.record("files.example", &[ip]);
        assert_eq!(handoff.cached_domain(ip), None);
        assert_eq!(domains.lookup(ip).as_deref(), Some("files.example"));
    }

    #[test]
    fn dial_observed_reports_a_rejected_target_before_failing() {
        let runtime = runtime();
        let dialer =
            RoutedFlowDialer::new(Arc::new(runtime), Arc::new(DomainCache::default()), None);
        let concrete_observer = Arc::new(DecisionObserver::default());
        let observer: Arc<dyn FlowObserver> = concrete_observer.clone();
        let key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40000".parse().expect("source"),
            "203.0.113.50:443".parse().expect("destination"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let result = dialer
                .dial_observed(
                    Target::new(Host::Domain("tracker.blocked.invalid".to_string()), 443),
                    7,
                    &key,
                    &observer,
                )
                .await;
            assert!(
                matches!(result, Err(OutboundError::Io(_))),
                "rejected target fails closed"
            );
        });
        let decisions = concrete_observer.decisions.lock().expect("decisions lock");
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].outcome, FlowOutcome::Block);
        assert_eq!(decisions[0].outbound, "reject");
        assert_eq!(decisions[0].rule, Some(1));
        assert_eq!(decisions[0].stage, "domain");
        assert_eq!(
            decisions[0].domain.as_deref(),
            Some("tracker.blocked.invalid")
        );
    }

    #[derive(Default)]
    pub(super) struct RecordingDirectEgress {
        allowed: Mutex<Vec<SocketAddr>>,
    }

    impl DirectEgress for RecordingDirectEgress {
        #[cfg(target_os = "macos")]
        fn allow_test_socket(
            &self,
            _socket: std::os::fd::OwnedFd,
            _source_port: u16,
            _destination: SocketAddr,
            _udp: bool,
        ) -> io::Result<crate::driver_macos::TestSocketPermit> {
            Err(io::Error::other(
                "test socket permits are unavailable in this fixture",
            ))
        }

        #[cfg(target_os = "windows")]
        fn allow_test_socket(
            &self,
            _socket: std::os::windows::io::OwnedSocket,
            _source_port: u16,
            _destination: SocketAddr,
            _udp: bool,
        ) -> io::Result<crate::driver_windows::TestSocketPermit> {
            unreachable!("routing tests do not acquire a profile-test permit");
        }

        fn allow_direct(&self, destination: SocketAddr) -> Result<(), OutboundError> {
            self.allowed
                .lock()
                .expect("direct egress lock")
                .push(destination);
            Ok(())
        }

        fn interface(&self) -> io::Result<String> {
            Ok("lo".to_string())
        }

        fn bind_socket(
            &self,
            _socket: RawSocket,
            _address: SocketAddr,
            _interface: &str,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    async fn start_echo_server(bind: &str) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .expect("echo listener binds");
        let address = listener.local_addr().expect("echo address");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    loop {
                        let read = match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => read,
                        };
                        if stream.write_all(&buffer[..read]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        address
    }

    async fn start_vless_echo_server() -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock vless binds");
        let address = listener.local_addr().expect("mock vless address");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    let (request, consumed) = loop {
                        let read = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => read,
                        };
                        buffer.extend_from_slice(&chunk[..read]);
                        if let Ok((request, consumed)) =
                            ordonnanz_protocols::vless::Request::decode(&buffer)
                        {
                            break (request, consumed);
                        }
                    };
                    let response = ordonnanz_protocols::vless::Response {
                        version: request.version,
                        addons: ordonnanz_protocols::vless::Addons::none(),
                    }
                    .encode()
                    .expect("encodes mock vless response");
                    if stream.write_all(&response).await.is_err() {
                        return;
                    }
                    let mut pending = buffer[consumed..].to_vec();
                    loop {
                        if !pending.is_empty() {
                            if stream.write_all(&pending).await.is_err() {
                                return;
                            }
                            pending.clear();
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => pending.extend_from_slice(&chunk[..read]),
                        }
                    }
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn tunnel_uses_distinct_prepared_connectors_for_tcp_and_udp() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TCP endpoint");
        let udp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("VLESS UDP endpoint");
        let router = Router::compile(
            &[Rule::new("secondary").with_suffixes(&["udp.example"])],
            "primary",
        )
        .expect("router");
        let connectors = ["primary", "secondary"]
            .map(|tag| {
                (
                    tag.to_string(),
                    OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
                        udp_mode: Default::default(),
                        server: format!("{tag}.example"),
                        port: 443,
                        uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
                        flow: None,
                        encryption: Some("none".into()),
                        tls: None,
                        xhttp: None,
                        post_quantum: Default::default(),
                        mark: None,
                    }),
                )
            })
            .into();
        let runtime = Arc::new(Runtime::with_outbounds(
            router,
            Pipeline::new(PipelineConfig::default()).expect("DNS"),
            connectors,
        ));
        let addresses = [
            ("primary", tcp.local_addr().expect("TCP address")),
            ("secondary", udp.local_addr().expect("UDP address")),
        ]
        .into();
        assert!(runtime.pin_transport_outbounds(&addresses, None));
        let dialer =
            RoutedFlowDialer::new(Arc::clone(&runtime), Arc::new(DomainCache::default()), None);
        let tcp_target = Target::new(Host::Domain("tcp.example".into()), 443);
        let udp_target = Target::new(Host::Domain("udp.example".into()), 53);
        let (tcp_flow, udp_flow, tcp_peer, udp_peer) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    dialer.dial(tcp_target),
                    dialer.open_datagram(udp_target),
                    tcp.accept(),
                    udp.accept()
                )
            })
            .await
            .expect("both named connectors were dialed");
        assert!(tcp_flow.is_ok());
        assert!(udp_flow.is_ok());
        assert!(tcp_peer.is_ok());
        assert!(udp_peer.is_ok());
        runtime.replace(
            Router::compile(&[], "secondary").expect("reload router"),
            Pipeline::new(PipelineConfig::default()).expect("reload DNS"),
        );
        assert_eq!(
            runtime
                .snapshot()
                .outbound("secondary")
                .expect("secondary")
                .port(),
            addresses["secondary"].port()
        );
    }

    #[tokio::test]
    async fn routed_dialer_records_direct_proxy_and_reject_flows_in_the_ledger() {
        use crate::traces::FlowLedger;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let direct_echo = start_echo_server("127.0.0.1:0").await;
        let proxy_echo: SocketAddr = "127.0.0.2:8080".parse().expect("proxy target");
        let mock_vless = start_vless_echo_server().await;
        let router = Router::compile(
            &[
                Rule::new("direct").with_cidrs(&["127.0.0.1/32"]),
                Rule::new("reject").with_cidrs(&["127.0.0.3/32"]),
            ],
            "proxy",
        )
        .expect("compiles router");
        let dns = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "test".to_string(),
                address: "udp://127.0.0.1:53".to_string(),
                detour: None,
            }],
            final_server: Some("test".to_string()),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        let config = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: mock_vless.ip().to_string(),
            port: mock_vless.port(),
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let runtime = Arc::new(Runtime::with_outbounds(
            router,
            dns,
            [("proxy".into(), config)].into(),
        ));
        let egress = Arc::new(RecordingDirectEgress::default());
        let dialer = RoutedFlowDialer::new(
            runtime,
            Arc::new(DomainCache::default()),
            Some(egress.clone()),
        );
        let ledger = Arc::new(FlowLedger::new(None, None));
        let observer = ledger.observer();

        let direct_target =
            Target::new(Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), direct_echo.port());
        let direct_key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40001".parse().expect("source"),
            direct_echo,
        );
        observer.opened(11, &direct_key);
        let mut direct_stream = dialer
            .dial_observed(direct_target, 11, &direct_key, &observer)
            .await
            .expect("direct dial");
        observer.dialed(11, &direct_key);
        let payload = b"direct-bypass-flow";
        direct_stream
            .write_all(payload)
            .await
            .expect("direct write");
        let mut direct_reply = vec![0_u8; payload.len()];
        direct_stream
            .read_exact(&mut direct_reply)
            .await
            .expect("direct read");
        assert_eq!(direct_reply, payload);
        observer.closed(
            11,
            &direct_key,
            payload.len() as u64,
            payload.len() as u64,
            "eof",
        );
        assert_eq!(
            egress.allowed.lock().expect("egress lock").as_slice(),
            &[direct_echo]
        );

        let proxy_target = Target::new(Host::Ipv4(Ipv4Addr::new(127, 0, 0, 2)), proxy_echo.port());
        let proxy_key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40002".parse().expect("source"),
            proxy_echo,
        );
        observer.opened(12, &proxy_key);
        let mut proxy_stream = dialer
            .dial_observed(proxy_target, 12, &proxy_key, &observer)
            .await
            .expect("proxy dial");
        observer.dialed(12, &proxy_key);
        let proxy_payload = b"tunnel-proxy-flow";
        proxy_stream
            .write_all(proxy_payload)
            .await
            .expect("proxy write");
        let mut proxy_reply = vec![0_u8; proxy_payload.len()];
        proxy_stream
            .read_exact(&mut proxy_reply)
            .await
            .expect("proxy read");
        assert_eq!(proxy_reply, proxy_payload);
        observer.closed(
            12,
            &proxy_key,
            proxy_payload.len() as u64,
            proxy_payload.len() as u64,
            "eof",
        );

        let reject_key = FlowKey::new(
            Transport::Tcp,
            "10.0.0.2:40003".parse().expect("source"),
            "127.0.0.3:443".parse().expect("destination"),
        );
        observer.opened(13, &reject_key);
        let rejected = dialer
            .dial_observed(
                Target::new(Host::Ipv4(Ipv4Addr::new(127, 0, 0, 3)), 443),
                13,
                &reject_key,
                &observer,
            )
            .await;
        assert!(rejected.is_err(), "reject decision fails closed");
        observer.closed(13, &reject_key, 0, 0, "error");

        let snapshot = ledger.connections(1);
        assert_eq!(snapshot.summary.session.direct, 1);
        assert_eq!(snapshot.summary.session.proxy, 1);
        assert_eq!(snapshot.summary.session.blocked, 1);
        assert_eq!(
            snapshot.summary.session_bytes.direct.up,
            payload.len() as u64
        );
        assert_eq!(
            snapshot.summary.session_bytes.direct.down,
            payload.len() as u64
        );
        assert_eq!(
            snapshot.summary.session_bytes.proxy.up,
            proxy_payload.len() as u64
        );
        assert_eq!(
            snapshot.summary.session_bytes.proxy.down,
            proxy_payload.len() as u64
        );
        let recent = snapshot.recent;
        assert!(recent.iter().any(|view| {
            view.decision == ordonnanz_observe::FlowDecision::Direct
                && view.bytes_up == payload.len() as u64
        }));
        assert!(recent.iter().any(|view| {
            view.decision == ordonnanz_observe::FlowDecision::Proxy
                && view.bytes_up == proxy_payload.len() as u64
        }));
        assert!(recent.iter().any(|view| {
            view.decision == ordonnanz_observe::FlowDecision::Block
                && view.close_reason.as_deref() == Some("error")
        }));
    }

    #[test]
    fn explicit_app_route_overrides_router_choice() {
        use ordonnanz_client_core::FlowOutcome;
        use ordonnanz_client_core::connector::OutboundConfig;
        let config = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "vpn.example".into(),
            port: 443,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            flow: None,
            encryption: Some("none".into()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let runtime = Runtime::with_outbounds(
            Router::compile(&[], "proxy").expect("router"),
            Pipeline::new(PipelineConfig::default()).expect("dns"),
            [("proxy".into(), config)].into(),
        );
        let snapshot = runtime.snapshot();
        let mut outbound = "proxy".to_string();
        let mut info = FlowRouteInfo {
            balancer: None,
            outcome: FlowOutcome::Proxy,
            outbound: "proxy".into(),
            rule: Some(2),
            stage: "final".into(),
            domain: Some("api.example".into()),
        };
        apply_app_route(&snapshot, &mut outbound, &mut info, AppRouteHint::Direct);
        assert_eq!(outbound, DIRECT_OUTBOUND);
        assert_eq!(info.outcome, FlowOutcome::Direct);
        assert_eq!(info.stage, "custom-app");
        assert_eq!(info.rule, None);
        let mut outbound = DIRECT_OUTBOUND.to_string();
        let mut info = FlowRouteInfo {
            balancer: None,
            outcome: FlowOutcome::Direct,
            outbound: DIRECT_OUTBOUND.into(),
            rule: Some(0),
            stage: "domain".into(),
            domain: Some("api.example".into()),
        };
        apply_app_route(&snapshot, &mut outbound, &mut info, AppRouteHint::Vpn);
        assert_eq!(outbound, "proxy");
        assert_eq!(info.outcome, FlowOutcome::Proxy);
        assert_eq!(info.stage, "custom-app");
        assert_eq!(info.rule, None);
        apply_app_route(&snapshot, &mut outbound, &mut info, AppRouteHint::Inherit);
        assert_eq!(outbound, "proxy");
    }
}
