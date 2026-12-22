//! Local mixed HTTP/SOCKS5 inbound used by system-proxy mode.
//!
//! Invariants: binds loopback unless `allow_lan` is explicitly enabled; only TCP CONNECT
//! streams are forwarded through the active tunnel outbound; no request header or URL is
//! logged; errors close the client connection without leaking credentials. Admission and read buffer
//! growth share a bounded budget. Excess clients wait in the listener backlog.

/// Default local proxy budget in full-size flow equivalents.
#[cfg(test)]
const MAX_LOCAL_PROXY_FLOWS: usize = 384;

/// Memory budget per configured unit, independent of the maximum size of a bulk read.
const FLOW_BUDGET_BYTES: usize = 8 * 1024;
const BULK_READ_BYTES: usize = 64 * 1024;
const INITIAL_FLOW_BYTES: u32 = 2 * 2048;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(test)]
use ordonnanz_client_core::connector::connect_outbound;
use ordonnanz_client_core::connector::{OutboundConfig, connect_pooled};
use ordonnanz_client_core::netstack::FlowBalancerDecision;
use ordonnanz_client_core::outbound::OutboundIo;
use ordonnanz_client_core::snapshot::BalancerActivity;
use ordonnanz_client_core::splice::AdaptiveReadBuffer;
use ordonnanz_client_core::{FlowOutcome, FlowRouteInfo, Runtime, RuntimeSnapshot};
use ordonnanz_config::{DIRECT_OUTBOUND, REJECT_OUTBOUND};
use ordonnanz_core::{Host, Target};
use ordonnanz_route::{Network, Query, balancer::Outcome};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::routing_log::RoutingLogSink;
use crate::traces::FlowLedger;
use crate::traffic::{ConnectionSink, TrafficSink};

/// Future returned by a local proxy dialer.
pub type DialFuture = Pin<Box<dyn Future<Output = std::io::Result<Box<dyn OutboundIo>>> + Send>>;
/// Target dialer used by the local mixed proxy.
pub type Dialer = Arc<dyn Fn(Target, &mut Option<FlowRouteInfo>) -> DialFuture + Send + Sync>;

/// Handle to a running local mixed proxy.
pub struct LocalProxyHandle {
    bind: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    runtime: tokio::runtime::Handle,
    probe_task: Option<tokio::task::AbortHandle>,
}

impl std::fmt::Debug for LocalProxyHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalProxyHandle")
            .field("bind", &self.bind)
            .finish_non_exhaustive()
    }
}

impl LocalProxyHandle {
    pub(crate) fn start_observatory(&mut self, runtime: Arc<Runtime>) {
        if let Some(task) = self.probe_task.take() {
            task.abort();
        }
        self.probe_task = Some(
            self.runtime
                .spawn(ordonnanz_client_core::observatory::follow_observatory(
                    runtime,
                ))
                .abort_handle(),
        );
    }

    /// The bound listen address (useful when binding port 0 in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.bind
    }

    fn signal_stop(&self) {
        if let Some(task) = &self.probe_task {
            task.abort();
        }
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Stop the listener and wait for its thread.
    pub fn stop(mut self) {
        self.signal_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for LocalProxyHandle {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn route_tcp_decision(
    snapshot: &ordonnanz_client_core::RuntimeSnapshot,
    target: &Target,
) -> (String, FlowRouteInfo) {
    let (domain, query) = match &target.host {
        Host::Domain(domain) => (
            Some(domain.clone()),
            Query::domain(domain, target.port, Network::Tcp),
        ),
        Host::Ipv4(address) => (
            None,
            Query::ip(IpAddr::V4(*address), target.port, Network::Tcp),
        ),
        Host::Ipv6(address) => (
            None,
            Query::ip(IpAddr::V6(*address), target.port, Network::Tcp),
        ),
    };
    resolve_connection_route(snapshot, &query, domain.as_deref())
}

pub(crate) fn resolve_connection_route(
    snapshot: &RuntimeSnapshot,
    query: &Query<'_>,
    domain: Option<&str>,
) -> (String, FlowRouteInfo) {
    let (_, mut info) = base_connection_route(snapshot, query, domain);
    apply_ordinary_route(snapshot, query.network, &mut info);
    (info.outbound.clone(), info)
}

pub(crate) fn apply_ordinary_route(
    snapshot: &RuntimeSnapshot,
    network: Network,
    info: &mut FlowRouteInfo,
) {
    if let Some((ordinary, _)) = measured_choices(snapshot, network, info) {
        apply_exit(snapshot, info, &ordinary, false);
    }
}

/// Compare permitted exits without advancing the configured balancer a second time.
pub(crate) fn measured_choices(
    snapshot: &RuntimeSnapshot,
    network: Network,
    info: &FlowRouteInfo,
) -> Option<(String, String)> {
    let b = info.balancer.as_ref()?;
    if info.outcome != FlowOutcome::Proxy || !matches!(b.selection, BalancerActivity::Member(_)) {
        return None;
    }
    let probes = snapshot.observatory()?;
    let (_, group) = snapshot.balancers().find(|(t, _)| *t == b.tag)?;
    let (ordinary, game) = probes.preferred_routes(group, &info.outbound, |tag| {
        tag != DIRECT_OUTBOUND
            && tag != REJECT_OUTBOUND
            && snapshot
                .outbound(tag)
                .is_some_and(|c| network != Network::Udp || c.supports_udp_association())
    });
    (ordinary != info.outbound || game != info.outbound)
        .then(|| (ordinary.to_owned(), game.to_owned()))
}

pub(crate) fn apply_exit(
    snapshot: &RuntimeSnapshot,
    info: &mut FlowRouteInfo,
    tag: &str,
    game: bool,
) {
    if tag == info.outbound {
        return;
    }
    if let Some(b) = info.balancer.as_mut() {
        info.outbound = tag.to_owned();
        info.stage = if game { "gaming" } else { "measured" }.into();
        b.selection = BalancerActivity::Member(info.outbound.clone());
        snapshot.record_balancer_activity(&b.tag, b.selection.clone());
    }
}

pub(crate) fn base_connection_route(
    snapshot: &RuntimeSnapshot,
    query: &Query<'_>,
    domain: Option<&str>,
) -> (String, FlowRouteInfo) {
    let decision = snapshot.route(query);
    let balancer = snapshot
        .choose_balancer(&decision.outbound)
        .map(|selection| {
            let selection = match selection {
                Outcome::Member(member) => BalancerActivity::Member(member.to_string()),
                Outcome::Fallback(member) => BalancerActivity::Fallback(member.to_string()),
                Outcome::Unavailable => BalancerActivity::Unavailable,
            };
            FlowBalancerDecision {
                tag: decision.outbound.clone(),
                selection,
            }
        });
    let outbound = match balancer.as_ref().map(|group| &group.selection) {
        Some(BalancerActivity::Member(member) | BalancerActivity::Fallback(member)) => {
            member.clone()
        }
        Some(BalancerActivity::Unavailable) => REJECT_OUTBOUND.to_string(),
        None => decision.outbound,
    };
    let outcome = if outbound == DIRECT_OUTBOUND {
        FlowOutcome::Direct
    } else if outbound == REJECT_OUTBOUND {
        FlowOutcome::Block
    } else {
        FlowOutcome::Proxy
    };
    let info = FlowRouteInfo {
        balancer,
        outcome,
        outbound: outbound.clone(),
        rule: decision.rule,
        stage: decision.stage.as_str().to_string(),
        domain: domain.map(str::to_string),
    };
    (outbound, info)
}

/// Build a dialer that follows the active route snapshot for each target.
///
/// Direct decisions dial the destination directly and rejected decisions fail closed.
/// A named decision uses the connector in the same snapshot. A single tunnel connector can
/// override it when the platform has already pinned and permitted that endpoint.
pub fn routed_dialer(runtime: Arc<Runtime>, tunnel: Option<OutboundConfig>) -> Dialer {
    let pool = ordonnanz_client_core::outbound::XhttpPool::default();
    Arc::new(move |target: Target, route: &mut Option<FlowRouteInfo>| {
        let snapshot = runtime.snapshot();
        let generation = snapshot.generation();
        let pool = pool.clone();
        let (outbound, info) = route_tcp_decision(&snapshot, &target);
        let config = tunnel
            .clone()
            .or_else(|| snapshot.outbound(&outbound).cloned());
        *route = Some(info);
        Box::pin(async move {
            if outbound == DIRECT_OUTBOUND {
                return connect_direct(&target).await;
            }
            if outbound == REJECT_OUTBOUND {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "destination rejected by routing policy",
                ));
            }
            let config = config.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "selected outbound has no connector",
                )
            })?;
            connect_pooled(&config, target, &pool, generation, &outbound)
                .await
                .map_err(|error| {
                    std::io::Error::other(ordonnanz_observe::redaction::redact(&error.to_string()))
                })
        })
    })
}

async fn connect_direct(target: &Target) -> std::io::Result<Box<dyn OutboundIo>> {
    let stream = match &target.host {
        Host::Ipv4(address) => {
            TcpStream::connect(std::net::SocketAddr::new(
                std::net::IpAddr::V4(*address),
                target.port,
            ))
            .await?
        }
        Host::Ipv6(address) => {
            TcpStream::connect(std::net::SocketAddr::new(
                std::net::IpAddr::V6(*address),
                target.port,
            ))
            .await?
        }
        Host::Domain(domain) => {
            let addresses = tokio::net::lookup_host((domain.as_str(), target.port)).await?;
            let mut last_error = None;
            let mut connected = None;
            for address in addresses {
                match TcpStream::connect(address).await {
                    Ok(stream) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(error) => last_error = Some(error),
                }
            }
            match connected {
                Some(stream) => stream,
                None => {
                    return Err(last_error.unwrap_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::AddrNotAvailable,
                            "direct destination resolved to no address",
                        )
                    }));
                }
            }
        }
    };
    Ok(Box::new(stream))
}

/// Build a dialer that forwards each target through a configured outbound.
#[cfg(test)]
pub fn profile_dialer(config: OutboundConfig) -> Dialer {
    Arc::new(move |target: Target, _route: &mut Option<FlowRouteInfo>| {
        let config = config.clone();
        Box::pin(async move {
            connect_outbound(&config, target).await.map_err(|error| {
                std::io::Error::other(ordonnanz_observe::redaction::redact(&error.to_string()))
            })
        })
    })
}

/// Start a mixed HTTP/SOCKS5 proxy listener with the given target dialer.
///
/// # Errors
///
/// Returns an I/O error when the bind address, listener setup or runtime setup fails.
#[cfg(test)]
pub fn start_local_proxy(bind: SocketAddr, dialer: Dialer) -> std::io::Result<LocalProxyHandle> {
    start_local_proxy_with_logs(bind, dialer, None)
}

/// Start a mixed HTTP/SOCKS5 proxy that records inbound, outbound and connection log
/// lines through `routing_log`.
///
/// # Errors
///
/// Returns an I/O error when the bind address, listener setup or runtime setup fails.
#[cfg(test)]
pub fn start_local_proxy_with_logs(
    bind: SocketAddr,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
) -> std::io::Result<LocalProxyHandle> {
    start_local_proxy_with_traffic(bind, dialer, routing_log, None)
}

/// Start a mixed HTTP/SOCKS5 proxy with optional live byte accounting through `traffic`.
///
/// # Errors
///
/// Returns an I/O error when the bind address, listener setup or runtime setup fails.
#[cfg(test)]
pub fn start_local_proxy_with_traffic(
    bind: SocketAddr,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
) -> std::io::Result<LocalProxyHandle> {
    start_local_proxy_with_limits(
        bind,
        dialer,
        routing_log,
        traffic,
        None,
        MAX_LOCAL_PROXY_FLOWS,
    )
}

/// Start a mixed HTTP/SOCKS5 proxy with a configurable buffer budget and live
/// connection counting.
///
/// # Errors
///
/// Returns an I/O error when the bind address, listener setup or runtime setup fails.
#[cfg(test)]
pub fn start_local_proxy_with_limits(
    bind: SocketAddr,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    connections: Option<ConnectionSink>,
    max_flows: usize,
) -> std::io::Result<LocalProxyHandle> {
    start_local_proxy_bounded_with_connections(
        bind,
        dialer,
        routing_log,
        traffic,
        connections,
        None,
        max_flows,
    )
}

/// Start a mixed HTTP/SOCKS5 proxy that also records per-flow decisions and traffic into
/// the shared flow ledger.
///
/// # Errors
///
/// Returns an I/O error when the bind address, listener setup or runtime setup fails.
pub(crate) fn start_local_proxy_with_ledger(
    bind: SocketAddr,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    connections: Option<ConnectionSink>,
    ledger: Option<Arc<FlowLedger>>,
    max_flows: usize,
) -> std::io::Result<LocalProxyHandle> {
    start_local_proxy_bounded_with_connections(
        bind,
        dialer,
        routing_log,
        traffic,
        connections,
        ledger,
        max_flows,
    )
}

#[cfg(test)]
fn start_local_proxy_bounded(
    bind: SocketAddr,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    max_flows: usize,
) -> std::io::Result<LocalProxyHandle> {
    start_local_proxy_bounded_with_connections(
        bind,
        dialer,
        routing_log,
        traffic,
        None,
        None,
        max_flows,
    )
}

fn start_local_proxy_bounded_with_connections(
    bind: SocketAddr,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    connections: Option<ConnectionSink>,
    ledger: Option<Arc<FlowLedger>>,
    max_flows: usize,
) -> std::io::Result<LocalProxyHandle> {
    let listener = std::net::TcpListener::bind(bind)?;
    let bind = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let runtime_handle = runtime.handle().clone();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let max_flows = max_flows.max(1);
    let thread = std::thread::spawn(move || {
        let budget = Arc::new(Semaphore::new(max_flows * FLOW_BUDGET_BYTES));
        let result = runtime.block_on(async move {
            let listener = TcpListener::from_std(listener)?;
            loop {
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                match tokio::time::timeout(Duration::from_millis(100), listener.accept()).await {
                    Ok(Ok((stream, _peer))) => {
                        // Hold at most one waiting socket outside the OS backlog.
                        let permit = loop {
                            if thread_stop.load(Ordering::SeqCst) {
                                return Ok(());
                            }
                            match tokio::time::timeout(
                                Duration::from_millis(100),
                                budget.clone().acquire_many_owned(INITIAL_FLOW_BYTES),
                            )
                            .await
                            {
                                Ok(Ok(permit)) => break permit,
                                Ok(Err(_)) => return Ok(()),
                                Err(_) => continue,
                            }
                        };
                        let pool = budget.clone();
                        let dialer = Arc::clone(&dialer);
                        let routing_log = routing_log.clone();
                        let traffic = traffic.clone();
                        let ledger = ledger.clone();
                        if let Some(sink) = &connections {
                            sink(1);
                        }
                        let connection_guard = ActiveConnectionGuard(connections.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _connection_guard = connection_guard;
                            let _ =
                                handle_client(stream, dialer, routing_log, traffic, ledger, pool)
                                    .await;
                        });
                    }
                    Ok(Err(_)) => continue,
                    Err(_) => continue,
                }
            }
            Ok::<(), std::io::Error>(())
        });
        let _ = result;
        runtime.shutdown_background();
    });
    Ok(LocalProxyHandle {
        bind,
        stop,
        thread: Some(thread),
        runtime: runtime_handle,
        probe_task: None,
    })
}

struct ActiveConnectionGuard(Option<ConnectionSink>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        if let Some(sink) = &self.0 {
            sink(-1);
        }
    }
}

#[derive(Clone)]
struct ProxyFlowContext {
    ledger: Arc<FlowLedger>,
    client: SocketAddr,
    listener: SocketAddr,
}

struct ProxyFlowGuard {
    ledger: Option<Arc<FlowLedger>>,
    flow_id: Option<u64>,
    closed: bool,
}

impl ProxyFlowGuard {
    fn open(flow: Option<&ProxyFlowContext>, destination: &str, domain: Option<&str>) -> Self {
        let (ledger, flow_id) = match flow {
            Some(context) => match context.ledger.open_proxy_flow(
                context.client,
                context.listener,
                destination,
                domain,
            ) {
                Some(flow_id) => (Some(Arc::clone(&context.ledger)), Some(flow_id)),
                None => (None, None),
            },
            None => (None, None),
        };
        Self {
            ledger,
            flow_id,
            closed: false,
        }
    }

    fn decide(&self, route: Option<&FlowRouteInfo>) {
        if let (Some(ledger), Some(flow_id), Some(route)) = (&self.ledger, self.flow_id, route) {
            ledger.decide_proxy_flow(flow_id, route);
        }
    }

    fn traffic_sink(&self, legacy: &Option<TrafficSink>) -> Option<TrafficSink> {
        match (&self.ledger, self.flow_id) {
            (Some(ledger), Some(flow_id)) => {
                let ledger = Arc::clone(ledger);
                Some(Arc::new(move |bytes_up, bytes_down| {
                    ledger.meter_proxy_flow(flow_id, bytes_up, bytes_down);
                }))
            }
            _ => legacy.clone(),
        }
    }

    fn close(&mut self, bytes_up: u64, bytes_down: u64, reason: &str) {
        if self.closed {
            return;
        }
        if let (Some(ledger), Some(flow_id)) = (&self.ledger, self.flow_id) {
            ledger.close_proxy_flow(flow_id, bytes_up, bytes_down, reason);
        }
        self.closed = true;
    }
}

impl Drop for ProxyFlowGuard {
    fn drop(&mut self) {
        if !self.closed {
            if let (Some(ledger), Some(flow_id)) = (&self.ledger, self.flow_id) {
                ledger.close_proxy_flow(flow_id, 0, 0, "aborted");
            }
            self.closed = true;
        }
    }
}

fn rejection_reason(route: Option<&FlowRouteInfo>) -> &'static str {
    match route.map(|info| info.outcome) {
        Some(FlowOutcome::Block) => "rejected",
        _ => "error",
    }
}

async fn handle_client(
    mut stream: TcpStream,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    ledger: Option<Arc<FlowLedger>>,
    pool: Arc<Semaphore>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let peer_addr = stream.peer_addr().ok();
    let listener_addr = stream.local_addr().ok();
    let peer = peer_addr
        .map(|address| address.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    emit_routing(
        &routing_log,
        "info",
        "inbound",
        format!("inbound/mixed[mixed-in]: inbound connection from {peer}"),
    );
    let flow = match (ledger, peer_addr, listener_addr) {
        (Some(ledger), Some(client), Some(listener)) => Some(ProxyFlowContext {
            ledger,
            client,
            listener,
        }),
        _ => None,
    };
    let mut first = [0_u8; 1];
    if tokio::time::timeout(Duration::from_secs(10), stream.read(&mut first)).await?? == 0 {
        return Ok(());
    }
    match first[0] {
        0x05 => handle_socks5(stream, dialer, routing_log, traffic, flow, pool).await,
        byte if byte.is_ascii_alphabetic() => {
            handle_http(stream, byte, dialer, routing_log, traffic, flow, pool).await
        }
        _ => Ok(()),
    }
}

fn report_traffic(sink: &Option<TrafficSink>, bytes_up: u64, bytes_down: u64) {
    if let Some(sink) = sink {
        sink(bytes_up, bytes_down);
    }
}

/// Bidirectional copy that reports live byte deltas as chunks move in either direction.
async fn copy_bidirectional_counted(
    client: &mut TcpStream,
    outbound: &mut dyn OutboundIo,
    traffic: &Option<TrafficSink>,
    pool: Arc<Semaphore>,
) -> std::io::Result<(u64, u64)> {
    let (mut client_read, mut client_write) = client.split();
    let (mut outbound_read, mut outbound_write) = tokio::io::split(outbound);
    let upload = async {
        let total = copy_direction(
            &mut client_read,
            &mut outbound_write,
            traffic,
            true,
            pool.clone(),
        )
        .await?;
        outbound_write.shutdown().await?;
        Ok::<u64, std::io::Error>(total)
    };
    let download = async {
        let total = copy_direction(
            &mut outbound_read,
            &mut client_write,
            traffic,
            false,
            pool.clone(),
        )
        .await?;
        client_write.shutdown().await?;
        Ok::<u64, std::io::Error>(total)
    };
    tokio::try_join!(upload, download)
}

async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    traffic: &Option<TrafficSink>,
    upload: bool,
    pool: Arc<Semaphore>,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = AdaptiveReadBuffer::pooled(BULK_READ_BYTES, pool);
    let mut total = 0_u64;
    loop {
        // Drain buffered protocol frames when input pauses, without delaying a ready read.
        let read = buffer.read(reader);
        tokio::pin!(read);
        let chunk = tokio::select! {
            biased;
            chunk = &mut read => chunk?,
            flushed = writer.flush(), if total > 0 => {
                flushed?;
                read.await?
            }
        };
        if chunk.is_empty() {
            break;
        }
        writer.write_all(chunk).await?;
        let read = chunk.len() as u64;
        total = total.saturating_add(read);
        if upload {
            report_traffic(traffic, read, 0);
        } else {
            report_traffic(traffic, 0, read);
        }
    }
    writer.flush().await?;
    Ok(total)
}

fn emit_routing(sink: &Option<RoutingLogSink>, level: &str, category: &str, message: String) {
    if let Some(sink) = sink {
        sink(level, category, message);
    }
}

fn destination_for(host: &Host, port: u16) -> String {
    match host {
        Host::Ipv6(_) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn record_dial_success(sink: &Option<RoutingLogSink>, destination: &str, started: Instant) {
    emit_routing(
        sink,
        "info",
        "outbound",
        format!(
            "outbound/vless[active]: outbound connection to {destination} ({}ms)",
            elapsed_ms(started)
        ),
    );
}

fn record_dial_failure(sink: &Option<RoutingLogSink>, destination: &str, error: &std::io::Error) {
    let detail = ordonnanz_observe::redaction::redact(&error.to_string());
    emit_routing(
        sink,
        "error",
        "outbound",
        format!("outbound/vless[active]: outbound connection to {destination} failed: {detail}"),
    );
}

fn record_close(
    sink: &Option<RoutingLogSink>,
    destination: &str,
    result: std::io::Result<(u64, u64)>,
) {
    match result {
        Ok((up, down)) => emit_routing(
            sink,
            "debug",
            "connection",
            format!("connection: connection to {destination} closed (up {up} B, down {down} B)"),
        ),
        Err(error) => {
            let detail = ordonnanz_observe::redaction::redact(&error.to_string());
            emit_routing(
                sink,
                "warn",
                "connection",
                format!("connection: connection to {destination} closed with error: {detail}"),
            );
        }
    }
}

async fn dial_target(
    dialer: &Dialer,
    target: Target,
) -> (std::io::Result<Box<dyn OutboundIo>>, Option<FlowRouteInfo>) {
    let mut route = None;
    let future = (dialer)(target, &mut route);
    (future.await, route)
}

async fn handle_socks5(
    mut stream: TcpStream,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    flow: Option<ProxyFlowContext>,
    pool: Arc<Semaphore>,
) -> std::io::Result<()> {
    let mut method_count = [0_u8; 1];
    stream.read_exact(&mut method_count).await?;
    let mut methods = vec![0_u8; usize::from(method_count[0])];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff]).await?;
        stream.flush().await?;
        return Ok(());
    }
    stream.write_all(&[5, 0]).await?;
    stream.flush().await?;

    let mut request = [0_u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        stream.flush().await?;
        return Ok(());
    }
    let host = match request[3] {
        1 => {
            let mut bytes = [0_u8; 4];
            stream.read_exact(&mut bytes).await?;
            Host::Ipv4(std::net::Ipv4Addr::from(bytes))
        }
        3 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            let mut bytes = vec![0_u8; usize::from(length[0])];
            stream.read_exact(&mut bytes).await?;
            let Ok(domain) = String::from_utf8(bytes) else {
                return Ok(());
            };
            if domain.is_empty() {
                return Ok(());
            }
            Host::Domain(domain)
        }
        4 => {
            let mut bytes = [0_u8; 16];
            stream.read_exact(&mut bytes).await?;
            Host::Ipv6(std::net::Ipv6Addr::from(bytes))
        }
        _ => {
            stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0_u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    if request[1] != 1 || port == 0 {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        stream.flush().await?;
        return Ok(());
    }
    let destination = destination_for(&host, port);
    let domain = match &host {
        Host::Domain(domain) => Some(domain.clone()),
        _ => None,
    };
    let mut guard = ProxyFlowGuard::open(flow.as_ref(), &destination, domain.as_deref());
    emit_routing(
        &routing_log,
        "info",
        "inbound",
        format!("inbound/mixed[mixed-in]: inbound connection to {destination}"),
    );
    let started = Instant::now();
    let (result, route) = dial_target(&dialer, Target::new(host, port)).await;
    guard.decide(route.as_ref());
    match result {
        Ok(mut outbound) => {
            record_dial_success(&routing_log, &destination, started);
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            let flow_traffic = guard.traffic_sink(&traffic);
            let result =
                copy_bidirectional_counted(&mut stream, &mut *outbound, &flow_traffic, pool).await;
            match &result {
                Ok((up, down)) => guard.close(*up, *down, "eof"),
                Err(_) => guard.close(0, 0, "error"),
            }
            record_close(&routing_log, &destination, result);
            Ok(())
        }
        Err(error) => {
            record_dial_failure(&routing_log, &destination, &error);
            guard.close(0, 0, rejection_reason(route.as_ref()));
            stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            Ok(())
        }
    }
}

async fn handle_http(
    mut stream: TcpStream,
    first: u8,
    dialer: Dialer,
    routing_log: Option<RoutingLogSink>,
    traffic: Option<TrafficSink>,
    flow: Option<ProxyFlowContext>,
    pool: Arc<Semaphore>,
) -> std::io::Result<()> {
    let mut head = vec![first];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 65_536 {
            return Ok(());
        }
        let mut byte = [0_u8; 1];
        if stream.read(&mut byte).await? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    if !version.starts_with("HTTP/1.") {
        stream
            .write_all(b"HTTP/1.1 505 HTTP Version Not Supported\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority(target) else {
            stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await?;
            return Ok(());
        };
        let destination = destination_for(&host, port);
        let domain = match &host {
            Host::Domain(domain) => Some(domain.clone()),
            _ => None,
        };
        let mut guard = ProxyFlowGuard::open(flow.as_ref(), &destination, domain.as_deref());
        emit_routing(
            &routing_log,
            "info",
            "inbound",
            format!("inbound/mixed[mixed-in]: inbound connection to {destination}"),
        );
        let started = Instant::now();
        let (result, route) = dial_target(&dialer, Target::new(host, port)).await;
        guard.decide(route.as_ref());
        match result {
            Ok(mut outbound) => {
                record_dial_success(&routing_log, &destination, started);
                stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: ordonnanz\r\n\r\n",
                    )
                    .await?;
                stream.flush().await?;
                let flow_traffic = guard.traffic_sink(&traffic);
                let result =
                    copy_bidirectional_counted(&mut stream, &mut *outbound, &flow_traffic, pool)
                        .await;
                match &result {
                    Ok((up, down)) => guard.close(*up, *down, "eof"),
                    Err(_) => guard.close(0, 0, "error"),
                }
                record_close(&routing_log, &destination, result);
            }
            Err(error) => {
                record_dial_failure(&routing_log, &destination, &error);
                guard.close(0, 0, rejection_reason(route.as_ref()));
                stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await?;
                stream.flush().await?;
            }
        }
        return Ok(());
    }
    let Ok(url) = reqwest::Url::parse(target) else {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    if url.scheme() != "http" {
        stream
            .write_all(b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }
    let Some(host_text) = url.host_str() else {
        return Ok(());
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let host = if let Ok(ip) = host_text.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(address) => Host::Ipv4(address),
            std::net::IpAddr::V6(address) => Host::Ipv6(address),
        }
    } else {
        Host::Domain(host_text.to_string())
    };
    let destination = destination_for(&host, port);
    let domain = match &host {
        Host::Domain(domain) => Some(domain.clone()),
        _ => None,
    };
    let mut guard = ProxyFlowGuard::open(flow.as_ref(), &destination, domain.as_deref());
    emit_routing(
        &routing_log,
        "info",
        "inbound",
        format!("inbound/mixed[mixed-in]: inbound connection to {destination}"),
    );
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let mut forwarded = format!("{method} {path} {version}\r\n");
    let mut has_host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "proxy-connection" || lower == "proxy-authorization" {
                continue;
            }
            if lower == "host" {
                has_host = true;
            }
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    if !has_host {
        forwarded.push_str(&format!("Host: {host_text}\r\n"));
    }
    forwarded.push_str("\r\n");
    let started = Instant::now();
    let (result, route) = dial_target(&dialer, Target::new(host, port)).await;
    guard.decide(route.as_ref());
    match result {
        Ok(mut outbound) => {
            record_dial_success(&routing_log, &destination, started);
            outbound.write_all(forwarded.as_bytes()).await?;
            outbound.flush().await?;
            let flow_traffic = guard.traffic_sink(&traffic);
            let header_bytes = forwarded.len() as u64;
            report_traffic(&flow_traffic, header_bytes, 0);
            let result =
                copy_bidirectional_counted(&mut stream, &mut *outbound, &flow_traffic, pool).await;
            match &result {
                Ok((up, down)) => guard.close(header_bytes.saturating_add(*up), *down, "eof"),
                Err(_) => guard.close(header_bytes, 0, "error"),
            }
            record_close(&routing_log, &destination, result);
        }
        Err(error) => {
            record_dial_failure(&routing_log, &destination, &error);
            guard.close(0, 0, rejection_reason(route.as_ref()));
            stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

fn parse_authority(raw: &str) -> Option<(Host, u16)> {
    if raw.contains('@') {
        return None;
    }
    let (host_text, port) = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        (host, port)
    } else if let Some((host, port)) = raw.rsplit_once(':') {
        (host, port.parse::<u16>().ok()?)
    } else {
        (raw, 80)
    };
    if host_text.is_empty() || port == 0 {
        return None;
    }
    let host = if let Ok(address) = host_text.parse::<std::net::Ipv4Addr>() {
        Host::Ipv4(address)
    } else if let Ok(address) = host_text.parse::<std::net::Ipv6Addr>() {
        Host::Ipv6(address)
    } else {
        Host::Domain(host_text.to_string())
    };
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, TcpListener as StdListener};
    use std::sync::Mutex;

    use ordonnanz_dns::{Pipeline, PipelineConfig};

    #[test]
    #[ignore = "manual single-connection loopback throughput measurement"]
    fn measure_single_stream() {
        use std::sync::atomic::AtomicUsize;

        let listener = StdListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let copies = Arc::new(AtomicUsize::new(0));
        let counter = copies.clone();
        let proxy = start_local_proxy_with_traffic(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            direct_dialer(),
            None,
            Some(Arc::new(move |_, _| {
                counter.fetch_add(1, Ordering::Relaxed);
            })),
        )
        .unwrap();
        let mut client = std::net::TcpStream::connect(proxy.local_addr()).unwrap();
        client
            .write_all(format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
            .unwrap();
        let timeout = Some(Duration::from_secs(10));
        client.set_read_timeout(timeout).unwrap();
        assert!(read_until(&client, b"\r\n\r\n").starts_with(b"HTTP/1.1 200"));
        let (mut peer, _) = listener.accept().unwrap();
        for socket in [&client, &peer] {
            socket.set_read_timeout(timeout).unwrap();
            socket.set_write_timeout(timeout).unwrap();
        }
        let payload: Vec<u8> = (0..=250).cycle().take(32 * 1024 * 1024).collect();
        let mut output = vec![0; payload.len()];
        for direction in ["upload", "download"] {
            let (source, destination) = if direction == "upload" {
                (&mut client, &mut peer)
            } else {
                (&mut peer, &mut client)
            };
            let mut rates = Vec::new();
            for round in 0..8 {
                output.fill(0);
                copies.store(0, Ordering::Relaxed);
                let start = Instant::now();
                std::thread::scope(|scope| {
                    scope.spawn(|| source.write_all(&payload).unwrap());
                    destination.read_exact(&mut output).unwrap();
                });
                let rate = 32.0 / start.elapsed().as_secs_f64();
                assert!(output == payload);
                if round > 0 {
                    rates.push(rate as usize);
                }
            }
            rates.sort_unstable();
            eprintln!(
                "{direction} MiB/s {rates:?}, last transfer copies {}",
                copies.load(Ordering::Relaxed)
            );
        }
        proxy.stop();
    }

    #[tokio::test]
    async fn buffered_request_reaches_peer_before_client_half_close() {
        let (mut client, mut input) = tokio::io::duplex(128);
        let (output, mut peer) = tokio::io::duplex(128);
        let task = tokio::spawn(async move {
            let mut writer = tokio::io::BufWriter::new(output);
            copy_direction(
                &mut input,
                &mut writer,
                &None,
                true,
                Arc::new(Semaphore::new(0)),
            )
            .await
        });
        client.write_all(b"request").await.unwrap();
        let mut request = [0; 7];
        tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&request, b"request");
        client.shutdown().await.unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 7);
    }

    #[tokio::test]
    async fn proxy_bursts_preserve_bytes_and_bound_each_copy() {
        let payload: Vec<u8> = (0..=250).cycle().take(1024 * 1024 + 17).collect();
        for upload in [true, false] {
            let chunks = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&chunks);
            let sink: TrafficSink = Arc::new(move |up, down| {
                assert_eq!(if upload { down } else { up }, 0);
                recorded.lock().unwrap().push((up + down) as usize);
            });
            let mut output = Vec::new();
            let pool = Arc::new(Semaphore::new(256 * 1024));
            let total = copy_direction(
                &mut payload.as_slice(),
                &mut output,
                &Some(sink),
                upload,
                pool.clone(),
            )
            .await
            .unwrap();
            assert_eq!(output, payload);
            assert_eq!(total, payload.len() as u64);
            let chunks = chunks.lock().unwrap();
            assert_eq!(chunks.iter().sum::<usize>(), payload.len());
            assert!(chunks[0] < BULK_READ_BYTES);
            assert_eq!(chunks.iter().copied().max(), Some(BULK_READ_BYTES));
            assert_eq!(pool.available_permits(), 256 * 1024);
        }
    }

    fn direct_dialer() -> Dialer {
        Arc::new(|target: Target, decision: &mut Option<FlowRouteInfo>| {
            *decision = Some(FlowRouteInfo {
                balancer: None,
                outcome: FlowOutcome::Direct,
                outbound: "direct".to_string(),
                rule: None,
                stage: "final".to_string(),
                domain: None,
            });
            Box::pin(async move {
                let ip = match target.host {
                    Host::Ipv4(address) => std::net::IpAddr::V4(address),
                    Host::Ipv6(address) => std::net::IpAddr::V6(address),
                    Host::Domain(domain) => tokio::net::lookup_host((domain.as_str(), target.port))
                        .await?
                        .next()
                        .ok_or_else(|| std::io::Error::other("no address"))?
                        .ip(),
                };
                let stream = TcpStream::connect(SocketAddr::new(ip, target.port)).await?;
                Ok(Box::new(stream) as Box<dyn OutboundIo>)
            })
        })
    }

    fn spawn_echo() -> (u16, Arc<AtomicBool>, JoinHandle<()>) {
        let listener = StdListener::bind("127.0.0.1:0").expect("echo bind");
        let port = listener.local_addr().expect("echo addr").port();
        listener.set_nonblocking(true).expect("echo nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buffer = [0_u8; 4096];
                        while let Ok(read) = stream.read(&mut buffer) {
                            if read == 0 {
                                break;
                            }
                            if stream.write_all(&buffer[..read]).is_err() {
                                break;
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, stop, thread)
    }

    fn read_until(mut stream: &std::net::TcpStream, marker: &[u8]) -> Vec<u8> {
        let mut collected = Vec::new();
        let mut byte = [0_u8; 1];
        while !collected.ends_with(marker) {
            let read = stream.read(&mut byte).expect("read marker");
            if read == 0 {
                break;
            }
            collected.push(byte[0]);
        }
        collected
    }

    #[test]
    fn light_connections_share_capacity_and_waiters_resume_without_reconnecting() {
        let entries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_entries = Arc::clone(&entries);
        let sink: RoutingLogSink = Arc::new(move |_level, _category, message| {
            sink_entries.lock().expect("routing log lock").push(message);
        });
        let handle = start_local_proxy_bounded(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            direct_dialer(),
            Some(sink),
            None,
            1,
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let first = std::net::TcpStream::connect(proxy).expect("connect first flow");
        let second = std::net::TcpStream::connect(proxy).expect("connect second flow");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let opened = entries
                .lock()
                .expect("routing log lock")
                .iter()
                .filter(|message| message.contains("inbound connection from"))
                .count();
            if opened >= 2 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "accept loop did not open two flows"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut third = std::net::TcpStream::connect(proxy).expect("connect third flow");
        third
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        third.write_all(&[5, 1, 0]).unwrap();
        third
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut reply = [0; 2];
        let error = third.read(&mut reply).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        drop(first);
        third
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        third.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [5, 0]);
        drop(second);
        handle.stop();
    }

    #[test]
    fn tracks_live_open_connections_for_status() {
        let (echo_port, stop, echo_thread) = spawn_echo();
        let counters = Arc::new(crate::traffic::TrafficCounters::default());
        let handle = start_local_proxy_with_limits(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            direct_dialer(),
            None,
            None,
            Some(counters.connection_sink()),
            4,
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut connect = std::net::TcpStream::connect(proxy).expect("connect proxy");
        connect
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .as_bytes(),
            )
            .expect("CONNECT");
        let head = read_until(&connect, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        let deadline = Instant::now() + Duration::from_secs(1);
        while counters.active_connections() != 1 {
            assert!(
                Instant::now() < deadline,
                "active connection was not counted"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(connect);
        let deadline = Instant::now() + Duration::from_secs(1);
        while counters.active_connections() != 0 {
            assert!(
                Instant::now() < deadline,
                "closed connection was not removed from active count"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        handle.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }

    #[test]
    fn socks5_connect_forwards_through_the_dialer() {
        let (echo_port, stop, echo_thread) = spawn_echo();
        let handle = start_local_proxy(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            direct_dialer(),
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(proxy).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream.write_all(&[5, 1, 0]).expect("greeting");
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).expect("choice");
        assert_eq!(choice, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&echo_port.to_be_bytes());
        stream.write_all(&request).expect("connect request");
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).expect("connect reply");
        assert_eq!(reply[1], 0);
        stream.write_all(b"ping").expect("write payload");
        let mut echoed = [0_u8; 4];
        stream.read_exact(&mut echoed).expect("read echo");
        assert_eq!(&echoed, b"ping");
        drop(stream);
        handle.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }

    #[test]
    fn counts_live_upload_and_download_bytes_while_connection_is_open() {
        let (echo_port, stop, echo_thread) = spawn_echo();
        let totals = Arc::new(Mutex::new((0_u64, 0_u64)));
        let sink_totals = Arc::clone(&totals);
        let traffic: TrafficSink = Arc::new(move |up, down| {
            let mut guard = sink_totals.lock().expect("traffic lock");
            guard.0 = guard.0.saturating_add(up);
            guard.1 = guard.1.saturating_add(down);
        });
        let handle = start_local_proxy_with_traffic(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            direct_dialer(),
            None,
            Some(traffic),
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut connect = std::net::TcpStream::connect(proxy).expect("connect proxy");
        connect
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .as_bytes(),
            )
            .expect("CONNECT");
        let head = read_until(&connect, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        connect.write_all(b"hello").expect("write tunneled");
        let mut echoed = [0_u8; 5];
        connect.read_exact(&mut echoed).expect("read echoed");
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let snapshot = *totals.lock().expect("traffic lock");
            if snapshot.0 >= 5 && snapshot.1 >= 5 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "live traffic counters did not update before connection close: {snapshot:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(connect);
        handle.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }

    #[test]
    fn routing_logs_record_inbound_outbound_and_failures() {
        let (echo_port, stop, echo_thread) = spawn_echo();
        let entries: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_entries = Arc::clone(&entries);
        let sink: RoutingLogSink = Arc::new(move |level, category, message| {
            sink_entries.lock().expect("routing log lock").push((
                level.to_string(),
                category.to_string(),
                message,
            ));
        });
        let handle = start_local_proxy_with_logs(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            direct_dialer(),
            Some(sink),
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut connect = std::net::TcpStream::connect(proxy).expect("connect proxy");
        connect
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .as_bytes(),
            )
            .expect("CONNECT");
        let head = read_until(&connect, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        connect.write_all(b"hello").expect("write tunneled");
        let mut echoed = [0_u8; 5];
        connect.read_exact(&mut echoed).expect("read echoed");
        drop(connect);
        handle.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();

        let lines = entries.lock().expect("routing log lock").clone();
        assert!(
            lines.iter().any(|(level, category, message)| {
                level == "info"
                    && category == "inbound"
                    && message
                        .contains("inbound/mixed[mixed-in]: inbound connection from 127.0.0.1:")
            }),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|(_, category, message)| {
                category == "inbound"
                    && message.contains(&format!("inbound connection to 127.0.0.1:{echo_port}"))
            }),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|(level, category, message)| {
                level == "info"
                    && category == "outbound"
                    && message.contains(&format!(
                        "outbound/vless[active]: outbound connection to 127.0.0.1:{echo_port}"
                    ))
            }),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .all(|(_, _, message)| !message.contains("GET ") && !message.contains("secret"))
        );

        let failing_entries: Arc<Mutex<Vec<(String, String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let failing_sink_entries = Arc::clone(&failing_entries);
        let failing_sink: RoutingLogSink = Arc::new(move |level, category, message| {
            failing_sink_entries
                .lock()
                .expect("routing log lock")
                .push((level.to_string(), category.to_string(), message));
        });
        let dialer: Dialer = Arc::new(|_target, _decision| {
            Box::pin(async {
                Err(std::io::Error::other(
                    "connect refused password=super-secret",
                ))
            })
        });
        let handle = start_local_proxy_with_logs(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            dialer,
            Some(failing_sink),
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(proxy).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream.write_all(&[5, 1, 0]).expect("socks greeting");
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).expect("socks choice");
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&443_u16.to_be_bytes());
        stream.write_all(&request).expect("connect request");
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).expect("connect reply");
        assert_eq!(reply[1], 1);
        drop(stream);
        handle.stop();
        let lines = failing_entries.lock().expect("routing log lock").clone();
        let failure = lines
            .iter()
            .find(|(level, category, _)| level == "error" && category == "outbound")
            .expect("dial failure log");
        assert!(
            failure
                .2
                .contains("outbound/vless[active]: outbound connection to 127.0.0.1:443 failed"),
            "{failure:?}"
        );
        assert!(!failure.2.contains("super-secret"), "{failure:?}");
    }

    #[test]
    fn http_connect_and_plain_proxy_rewrite_requests() {
        let (echo_port, stop, echo_thread) = spawn_echo();
        let handle = start_local_proxy(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            direct_dialer(),
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();

        let mut connect = std::net::TcpStream::connect(proxy).expect("connect proxy");
        connect
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        connect
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .as_bytes(),
            )
            .expect("CONNECT");
        let head = read_until(&connect, b"\r\n\r\n");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        connect.write_all(b"hello").expect("write tunneled");
        let mut echoed = [0_u8; 5];
        connect.read_exact(&mut echoed).expect("read echoed");
        assert_eq!(&echoed, b"hello");
        drop(connect);

        let mut plain = std::net::TcpStream::connect(proxy).expect("connect proxy");
        plain
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        plain
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        plain
            .write_all(
                format!(
                    "GET http://127.0.0.1:{echo_port}/path?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("GET");
        let mut response = Vec::new();
        let mut chunk = [0_u8; 512];
        while response.len() < 40 {
            match plain.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("GET /path?q=1 HTTP/1.1\r\n"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("proxy-connection"));
        drop(plain);
        handle.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }

    #[test]
    fn routed_dialer_connects_direct_and_rejects_rejected_targets() {
        let (echo_port, stop, echo_thread) = spawn_echo();
        let router = ordonnanz_route::Router::compile(
            &[
                ordonnanz_route::Rule::new("direct").with_cidrs(&["127.0.0.1/32"]),
                ordonnanz_route::Rule::new("reject").with_domains(&["blocked.invalid"]),
            ],
            "proxy",
        )
        .expect("compiles router");
        let dns = PipelineConfig {
            servers: vec![ordonnanz_dns::Server {
                tag: "test".to_string(),
                address: "udp://127.0.0.1:53".to_string(),
                detour: None,
            }],
            final_server: Some("test".to_string()),
            ..PipelineConfig::default()
        };
        let runtime = Arc::new(Runtime::new(router, Pipeline::new(dns).expect("pipeline")));
        let config = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: 9,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let dialer = routed_dialer(runtime, Some(config));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut direct_route = None;
            let mut outbound = dialer(
                Target::new(Host::Ipv4(std::net::Ipv4Addr::LOCALHOST), echo_port),
                &mut direct_route,
            )
            .await
            .expect("direct dial");
            assert_eq!(
                direct_route.as_ref().map(|route| route.outcome),
                Some(FlowOutcome::Direct)
            );
            tokio::io::AsyncWriteExt::write_all(&mut outbound, b"direct")
                .await
                .expect("write direct");
            let mut echoed = [0_u8; 6];
            tokio::io::AsyncReadExt::read_exact(&mut outbound, &mut echoed)
                .await
                .expect("read direct");
            assert_eq!(&echoed, b"direct");

            let mut rejected_route = None;
            let rejected = match dialer(
                Target::new(Host::Domain("blocked.invalid".to_string()), 80),
                &mut rejected_route,
            )
            .await
            {
                Ok(_) => panic!("reject decision must fail"),
                Err(error) => error,
            };
            assert_eq!(rejected.kind(), std::io::ErrorKind::ConnectionRefused);
            assert_eq!(
                rejected_route.as_ref().map(|route| route.outcome),
                Some(FlowOutcome::Block)
            );
        });
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }

    #[tokio::test]
    async fn routed_proxy_dials_each_named_outbound_and_refuses_a_missing_connector() {
        let east = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("east listener");
        let west = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("west listener");
        let connector = |port| {
            OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
                udp_mode: Default::default(),
                server: "127.0.0.1".to_string(),
                port,
                uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
                flow: None,
                encryption: None,
                tls: None,
                xhttp: None,
                post_quantum: Default::default(),
                mark: None,
            })
        };
        let router = ordonnanz_route::Router::compile(
            &[
                ordonnanz_route::Rule::new("west").with_domains(&["west.example.test"]),
                ordonnanz_route::Rule::new("missing").with_domains(&["missing.example.test"]),
            ],
            "east",
        )
        .expect("router");
        let outbounds = std::collections::BTreeMap::from([
            (
                "east".to_string(),
                connector(east.local_addr().expect("east address").port()),
            ),
            (
                "west".to_string(),
                connector(west.local_addr().expect("west address").port()),
            ),
        ]);
        let pipeline = Pipeline::new(PipelineConfig::default()).expect("pipeline");
        let dial = routed_dialer(
            Arc::new(Runtime::with_outbounds(router, pipeline, outbounds)),
            None,
        );

        for (domain, tag, listener) in [
            ("west.example.test", "west", west),
            ("east.example.test", "east", east),
        ] {
            let target = Target::new(Host::Domain(domain.to_string()), 443);
            let mut decision = None;
            let stream = dial(target, &mut decision).await.expect("dial outbound");
            let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await;
            assert!(
                accepted.is_ok_and(|connection| connection.is_ok()),
                "{tag} received no connection"
            );
            assert_eq!(decision.expect("decision").outbound, tag);
            drop(stream);
        }

        let mut decision = None;
        let target = Target::new(Host::Domain("missing.example.test".to_string()), 443);
        assert!(
            matches!(dial(target, &mut decision).await, Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
    }

    #[tokio::test]
    async fn routed_proxy_rotates_rule_and_final_connections_across_the_same_group() {
        let east = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("east listener");
        let west = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("west listener");
        let make_outbound = |tag, listener: &TcpListener| {
            serde_json::json!({
                "type": "vless", "tag": tag, "server": "127.0.0.1",
                "server_port": listener.local_addr().expect("address").port(),
                "uuid": "00000000-0000-4000-8000-000000000001"
            })
        };
        let input = serde_json::json!({
            "config_version": 1,
            "outbounds": [make_outbound("east", &east), make_outbound("west", &west)],
            "route": {
                "balancers": [{
                    "tag": "pool", "members": ["east", "west"], "strategy": "round_robin"
                }],
                "rules": [{
                    "domain": ["matched.example.test"], "balancer": "pool"
                }],
                "final_balancer": "pool"
            }
        });
        let config = ordonnanz_config::load_str(&input.to_string()).expect("valid profile");
        let profile = crate::profile::build_profile(config.config(), None).expect("compile");
        assert_eq!(profile.route_target(), "pool");
        let runtime = crate::reload::runtime_from_parts(
            profile.router,
            profile.dns,
            profile.outbounds,
            profile.balancers,
            profile.observatory,
        )
        .expect("runtime");
        let dial = routed_dialer(Arc::new(runtime), None);

        for (domain, tag, listener, rule) in [
            ("matched.example.test", "east", &east, Some(0)),
            ("other.example.test", "west", &west, None),
            ("matched.example.test", "east", &east, Some(0)),
        ] {
            let target = Target::new(Host::Domain(domain.to_string()), 443);
            let mut decision = None;
            let stream = dial(target, &mut decision).await.expect("dial outbound");
            let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await;
            assert!(
                accepted.is_ok_and(|connection| connection.is_ok()),
                "{tag} received no connection"
            );
            let decision = decision.expect("route decision");
            assert_eq!(decision.outbound, tag);
            assert_eq!(decision.rule, rule);
            drop(stream);
        }
    }

    #[tokio::test]
    async fn observed_groups_dial_the_healthy_member_and_recover_after_failure() {
        use ordonnanz_protocols::vless::Request;
        use std::sync::atomic::AtomicU16;
        use tokio::sync::mpsc;

        async fn peer(
            listener: TcpListener,
            status: Arc<AtomicU16>,
            tag: &'static str,
            flows: mpsc::UnboundedSender<&'static str>,
        ) {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut header = Vec::new();
                let request = loop {
                    if let Ok((request, _)) = Request::decode(&header) {
                        break request;
                    }
                    assert!(header.len() < 1024);
                    header.push(stream.read_u8().await.expect("VLESS header"));
                };
                stream.write_all(&[0, 0]).await.expect("VLESS response");
                if request.target.expect("target").host
                    == Host::Domain("probe.example.test".to_string())
                {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        assert!(request.len() < 1024);
                        request.push(stream.read_u8().await.expect("HTTP header"));
                    }
                    assert!(request.starts_with(b"HEAD /health HTTP/1.1\r\n"));
                    let code = status.load(Ordering::Acquire);
                    stream
                        .write_all(
                            format!("HTTP/1.1 {code} Probe\r\nContent-Length: 0\r\n\r\n")
                                .as_bytes(),
                        )
                        .await
                        .expect("probe response");
                } else {
                    flows.send(tag).expect("flow receiver");
                }
            }
        }

        let east = TcpListener::bind("127.0.0.1:0").await.expect("east");
        let west = TcpListener::bind("127.0.0.1:0").await.expect("west");
        let make_outbound = |tag, listener: &TcpListener| {
            serde_json::json!({
                "type": "vless", "tag": tag, "server": "127.0.0.1",
                "server_port": listener.local_addr().expect("address").port(),
                "uuid": "00000000-0000-4000-8000-000000000001"
            })
        };
        let input = serde_json::json!({
            "config_version": 1,
            "outbounds": [make_outbound("peer-east", &east), make_outbound("peer-west", &west)],
            "route": {
                "balancers": [
                    {"tag": "fast", "selector": ["peer-"], "strategy": "least_ping"},
                    {"tag": "stable", "selector": ["peer-"], "strategy": "least_load"}
                ],
                "observatory": {
                    "mode": "burst", "subject_selector": ["peer-"],
                    "probe": {"destination": "http://probe.example.test/health", "interval": "20ms",
                              "sampling": 1, "timeout": "1s", "http_method": "HEAD"}
                },
                "rules": [{"domain": ["stable.example.test"], "balancer": "stable"}],
                "final_balancer": "fast"
            }
        });
        let config = ordonnanz_config::load_str(&input.to_string()).expect("valid profile");
        let profile = crate::profile::build_profile(config.config(), None).expect("profile");
        let runtime = Arc::new(
            crate::reload::runtime_from_parts(
                profile.router,
                profile.dns,
                profile.outbounds,
                profile.balancers,
                profile.observatory,
            )
            .expect("runtime"),
        );
        let dial = routed_dialer(runtime.clone(), None);
        let (flows, mut actual) = mpsc::unbounded_channel();
        let east_status = Arc::new(AtomicU16::new(204));
        let west_status = Arc::new(AtomicU16::new(503));
        let east_task = tokio::spawn(peer(east, east_status.clone(), "peer-east", flows.clone()));
        let west_task = tokio::spawn(peer(west, west_status.clone(), "peer-west", flows));
        let mut proxy =
            start_local_proxy("127.0.0.1:0".parse().expect("listen address"), dial.clone())
                .expect("proxy");
        proxy.start_observatory(Arc::clone(&runtime));

        let wait_for = |expected| {
            let runtime = runtime.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        let snapshot = runtime.snapshot();
                        if [
                            snapshot.select_balancer("fast"),
                            snapshot.select_balancer("stable"),
                        ]
                        .into_iter()
                        .all(|selection| selection == Some(expected))
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("updated observations");
            }
        };

        wait_for(Outcome::Member("peer-east")).await;
        let report = crate::balancer_status::read(Some(&runtime.snapshot()));
        assert_eq!(report.groups.len(), 2);
        assert_eq!(
            report.outbounds[0].health,
            ordonnanz_control::BalancerHealth::Healthy
        );
        assert_eq!(
            report.outbounds[1].health,
            ordonnanz_control::BalancerHealth::Unreachable
        );
        let mut decision = None;
        let target = Target::new(Host::Domain("fast.example.test".to_string()), 443);
        let stream = dial(target, &mut decision).await.expect("healthy dial");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), actual.recv())
                .await
                .expect("flow"),
            Some("peer-east")
        );
        drop(stream);

        east_status.store(503, Ordering::Release);
        wait_for(Outcome::Unavailable).await;
        let target = Target::new(Host::Domain("fast.example.test".to_string()), 443);
        assert!(dial(target, &mut decision).await.is_err());
        let report = crate::balancer_status::read(Some(&runtime.snapshot()));
        assert_eq!(
            report.groups[0].last_selection,
            Some(ordonnanz_control::BalancerSelectionView::Unavailable)
        );

        west_status.store(204, Ordering::Release);
        wait_for(Outcome::Member("peer-west")).await;
        let report = crate::balancer_status::read(Some(&runtime.snapshot()));
        assert_eq!(
            report.outbounds[1].health,
            ordonnanz_control::BalancerHealth::Healthy
        );
        let target = Target::new(Host::Domain("stable.example.test".to_string()), 443);
        let stream = dial(target, &mut decision).await.expect("recovered dial");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), actual.recv())
                .await
                .expect("flow"),
            Some("peer-west")
        );
        drop(stream);

        proxy.stop();
        east_task.abort();
        west_task.abort();
    }

    #[tokio::test]
    async fn profile_dialer_returns_errors_without_logging_credentials() {
        let config = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: 9,
            uuid: "synthetic-uuid-placeholder".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let dialer = profile_dialer(config);
        let target = Target::new(Host::Domain("example.com".to_string()), 80);
        let mut route = None;
        let future = dialer(target, &mut route);
        let error = match future.await {
            Ok(_) => panic!("invalid uuid must fail"),
            Err(error) => error,
        };
        assert!(!error.to_string().contains("synthetic-uuid-placeholder"));
    }

    #[test]
    fn ledger_records_live_local_proxy_flows_decisions_and_traffic() {
        use ordonnanz_observe::{FlowDecision, FlowIngress};

        let (echo_port, stop, echo_thread) = spawn_echo();
        let ledger = Arc::new(FlowLedger::new(None, None));
        let dialer: Dialer = Arc::new(|target, route| {
            let domain = match &target.host {
                Host::Domain(domain) => Some(domain.clone()),
                _ => None,
            };
            *route = Some(FlowRouteInfo {
                balancer: None,
                outcome: FlowOutcome::Direct,
                outbound: "direct".to_string(),
                rule: Some(0),
                stage: "domain".to_string(),
                domain: domain.clone(),
            });
            let port = target.port;
            Box::pin(async move {
                let stream =
                    TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
                        .await?;
                Ok(Box::new(stream) as Box<dyn OutboundIo>)
            })
        });
        let handle = start_local_proxy_with_ledger(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            dialer,
            None,
            None,
            None,
            Some(Arc::clone(&ledger)),
            4,
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(proxy).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream.write_all(&[5, 1, 0]).expect("greeting");
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).expect("choice");
        assert_eq!(choice, [5, 0]);
        let domain = b"echo.example";
        let mut request = vec![5, 1, 0, 3, domain.len() as u8];
        request.extend_from_slice(domain);
        request.extend_from_slice(&echo_port.to_be_bytes());
        stream.write_all(&request).expect("connect request");
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).expect("connect reply");
        assert_eq!(reply[1], 0);
        stream.write_all(b"ping").expect("write payload");
        let mut echoed = [0_u8; 4];
        stream.read_exact(&mut echoed).expect("read echo");
        assert_eq!(&echoed, b"ping");

        let live = ledger.connections(1);
        assert_eq!(live.total, 1);
        let flow = &live.connections[0];
        assert_eq!(flow.transport, "tcp");
        assert_eq!(flow.ingress, Some(FlowIngress::LocalProxy));
        assert_eq!(flow.destination, format!("echo.example:{echo_port}"));
        assert_eq!(flow.domain.as_deref(), Some("echo.example"));
        assert_eq!(flow.decision, FlowDecision::Direct);
        assert_eq!(flow.outbound, "direct");
        assert_eq!(flow.rule, Some(0));
        assert_eq!(flow.stage.as_deref(), Some("domain"));
        assert!(flow.source.starts_with("127.0.0.1:"));
        assert_eq!(live.summary.active.direct, 1);
        assert_eq!(live.summary.session.direct, 1);
        assert!(flow.bytes_up >= 4);
        let tuple = ledger
            .attribution_tuple("local_proxy", flow.id)
            .expect("proxy attribution tuple is captured");
        assert_eq!(tuple.client, stream.local_addr().expect("client endpoint"));
        assert_eq!(tuple.remote, proxy);

        drop(stream);
        let deadline = Instant::now() + Duration::from_secs(2);
        let done = loop {
            let snapshot = ledger.connections(2);
            if snapshot.connections.is_empty() && !snapshot.recent.is_empty() {
                break snapshot;
            }
            assert!(
                Instant::now() < deadline,
                "proxy flow did not close: {snapshot:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let recent = &done.recent[0];
        assert_eq!(recent.ingress, Some(FlowIngress::LocalProxy));
        assert_eq!(recent.decision, FlowDecision::Direct);
        assert_eq!(recent.close_reason.as_deref(), Some("eof"));
        assert!(recent.bytes_up >= 4);
        assert!(recent.bytes_down >= 4);
        assert_eq!(done.summary.session_bytes.direct.up, recent.bytes_up);
        assert_eq!(done.summary.session_bytes.direct.down, recent.bytes_down);

        handle.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }

    #[test]
    fn ledger_records_blocked_local_proxy_attempts_as_recent_zero_byte_flows() {
        use ordonnanz_observe::{FlowDecision, FlowIngress};

        let ledger = Arc::new(FlowLedger::new(None, None));
        let dialer: Dialer = Arc::new(|_target, route| {
            *route = Some(FlowRouteInfo {
                balancer: None,
                outcome: FlowOutcome::Block,
                outbound: "reject".to_string(),
                rule: Some(1),
                stage: "domain".to_string(),
                domain: Some("blocked.invalid".to_string()),
            });
            Box::pin(async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "destination rejected by routing policy",
                ))
            })
        });
        let handle = start_local_proxy_with_ledger(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            dialer,
            None,
            None,
            None,
            Some(Arc::clone(&ledger)),
            4,
        )
        .expect("proxy starts");
        let proxy = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(proxy).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream.write_all(&[5, 1, 0]).expect("greeting");
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).expect("choice");
        let domain = b"blocked.invalid";
        let mut request = vec![5, 1, 0, 3, domain.len() as u8];
        request.extend_from_slice(domain);
        request.extend_from_slice(&80_u16.to_be_bytes());
        stream.write_all(&request).expect("connect request");
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).expect("failure reply");
        assert_eq!(reply[1], 1);

        let deadline = Instant::now() + Duration::from_secs(2);
        let done = loop {
            let snapshot = ledger.connections(3);
            if snapshot.connections.is_empty() && !snapshot.recent.is_empty() {
                break snapshot;
            }
            assert!(
                Instant::now() < deadline,
                "blocked proxy flow did not close: {snapshot:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(done.total, 0);
        let blocked = &done.recent[0];
        assert_eq!(blocked.ingress, Some(FlowIngress::LocalProxy));
        assert_eq!(blocked.decision, FlowDecision::Block);
        assert_eq!(blocked.domain.as_deref(), Some("blocked.invalid"));
        assert_eq!(blocked.close_reason.as_deref(), Some("rejected"));
        assert_eq!((blocked.bytes_up, blocked.bytes_down), (0, 0));
        assert_eq!(done.summary.session.blocked, 1);
        assert_eq!(done.summary.session_bytes.blocked.up, 0);
        assert_eq!(done.summary.active.blocked, 0);

        handle.stop();
    }
}
