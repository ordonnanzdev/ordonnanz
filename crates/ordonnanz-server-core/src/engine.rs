//! The server engine: listen, authenticate, relay.
//!
//! One inbound owns one listener. A connection is authenticated by its protocol codec, the
//! request names a target, and the engine relays bytes with half-close in both directions.
//! A connection that fails authentication is replayed to the configured fallback, so a
//! scanner sees an ordinary web server instead of a closed port.
//!
//! Invariants: the engine never reports bytes it did not copy; a rejected connection is
//! either relayed to the fallback or closed, never answered by the proxy; UDP associate is
//! refused explicitly because the datagram path is not implemented yet.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::trojan::{self, Command, IndexedHandshake};
use ordonnanz_route::{Egress, HotServerRouter, Network, ServerOutcome, ServerQuery};
use ordonnanz_transport::tls::{self, RealityAccept, RealityServerConfig, TlsServerConfig};
use ordonnanz_transport::{TcpOptions, dial};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Counters for one client credential.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientCounters {
    /// Bytes from the client to targets.
    pub bytes_up: u64,
    /// Bytes from targets to the client.
    pub bytes_down: u64,
    /// Authenticated connections made with this credential.
    pub connections: u64,
}

#[derive(Debug, Default)]
struct OnlineState {
    total: BTreeMap<String, u64>,
    ips: BTreeMap<String, BTreeMap<IpAddr, u64>>,
}

/// Byte counters for one inbound and for each attributed client.
#[derive(Debug, Default)]
pub struct Meter {
    up: AtomicU64,
    down: AtomicU64,
    connections: AtomicU64,
    rejected: AtomicU64,
    clients: Mutex<BTreeMap<String, ClientCounters>>,
    online: Mutex<OnlineState>,
}

impl Meter {
    /// Bytes from clients to targets.
    pub fn bytes_up(&self) -> u64 {
        self.up.load(Ordering::Relaxed)
    }

    /// Bytes from targets to clients.
    pub fn bytes_down(&self) -> u64 {
        self.down.load(Ordering::Relaxed)
    }

    /// Connections that authenticated.
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// Connections that were rejected, whether or not they were relayed to a fallback.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Total bytes a client has moved through this process so far.
    pub fn client_bytes(&self, client: &str) -> u64 {
        let guard = match self.clients.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(client).map_or(0, |counters| {
            counters.bytes_up.saturating_add(counters.bytes_down)
        })
    }

    /// Active authenticated connections per client, sorted by client identifier.
    pub fn online_clients(&self) -> BTreeMap<String, u64> {
        let guard = match self.online.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.total.clone()
    }

    /// Active source addresses per client, sorted for deterministic reports and tests.
    pub fn online_addresses(&self) -> BTreeMap<String, Vec<IpAddr>> {
        let guard = match self.online.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .ips
            .iter()
            .map(|(client, addresses)| {
                (
                    client.clone(),
                    addresses.keys().copied().collect::<Vec<IpAddr>>(),
                )
            })
            .collect()
    }

    fn try_track_online<'a>(
        &'a self,
        client: Option<&'a str>,
        peer: IpAddr,
        ip_limit: u32,
    ) -> Option<OnlineGuard<'a>> {
        let Some(client) = client else {
            return Some(OnlineGuard {
                meter: self,
                client: None,
                peer: None,
            });
        };
        let mut guard = match self.online.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let addresses = guard.ips.entry(client.to_string()).or_default();
        if ip_limit > 0
            && !addresses.contains_key(&peer)
            && addresses.len() >= usize::try_from(ip_limit).unwrap_or(usize::MAX)
        {
            return None;
        }
        *addresses.entry(peer).or_insert(0) += 1;
        *guard.total.entry(client.to_string()).or_insert(0) += 1;
        Some(OnlineGuard {
            meter: self,
            client: Some(client),
            peer: Some(peer),
        })
    }

    fn end_online(&self, client: &str, peer: IpAddr) {
        let mut guard = match self.online.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(addresses) = guard.ips.get_mut(client) {
            if let Some(count) = addresses.get_mut(&peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    addresses.remove(&peer);
                }
            }
            if addresses.is_empty() {
                guard.ips.remove(client);
            }
        }
        if let Some(count) = guard.total.get_mut(client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.total.remove(client);
            }
        }
    }

    /// Per-client counters, sorted by client identifier.
    pub fn clients(&self) -> BTreeMap<String, ClientCounters> {
        let guard = match self.clients.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.clone()
    }

    fn record_connection(&self, client: Option<&str>) {
        self.connections.fetch_add(1, Ordering::Relaxed);
        if let Some(client) = client {
            self.with_client(client, |counters| counters.connections += 1);
        }
    }

    fn record_flow(&self, client: Option<&str>, up: u64, down: u64) {
        self.up.fetch_add(up, Ordering::Relaxed);
        self.down.fetch_add(down, Ordering::Relaxed);
        if let Some(client) = client {
            self.with_client(client, |counters| {
                counters.bytes_up += up;
                counters.bytes_down += down;
            });
        }
    }

    fn with_client(&self, client: &str, update: impl FnOnce(&mut ClientCounters)) {
        let mut guard = match self.clients.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        update(guard.entry(client.to_string()).or_default());
    }
}

/// Decrements a client's active connection count when the serving task ends, including
/// error and quota-cut paths.
struct OnlineGuard<'a> {
    meter: &'a Meter,
    client: Option<&'a str>,
    peer: Option<IpAddr>,
}

impl Drop for OnlineGuard<'_> {
    fn drop(&mut self) {
        if let (Some(client), Some(peer)) = (self.client, self.peer) {
            self.meter.end_online(client, peer);
        }
    }
}

/// Future returned by a named outbound dialer.
pub type OutboundDialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;

/// A named outbound handler the server engine can dial through.
///
/// The control plane (or a test) supplies one per outbound tag; a `Route` or balancer
/// member that names no configured dialer fails closed instead of dialing direct.
pub trait OutboundDialer: Send + Sync {
    /// Open a stream to `target` using the supplied per-flow egress options.
    fn dial(&self, target: Target, egress: Egress) -> OutboundDialFuture<'_>;
}

/// Named outbound dialers shared by every inbound and replaceable on routing updates.
#[derive(Default)]
pub struct OutboundRegistry {
    dialers: RwLock<BTreeMap<String, Arc<dyn OutboundDialer>>>,
}

impl OutboundRegistry {
    /// Build an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a registry from an explicit map of named dialers.
    pub fn from_map(dialers: BTreeMap<String, Arc<dyn OutboundDialer>>) -> Self {
        Self {
            dialers: RwLock::new(dialers),
        }
    }

    /// Swap the complete named outbound set atomically for new flows.
    pub fn replace(&self, dialers: BTreeMap<String, Arc<dyn OutboundDialer>>) {
        let mut guard = match self.dialers.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = dialers;
    }

    /// Look up a named dialer without holding the registry lock across dialing.
    pub fn get(&self, tag: &str) -> Option<Arc<dyn OutboundDialer>> {
        let guard = match self.dialers.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(tag).cloned()
    }

    /// Number of configured named outbounds.
    pub fn len(&self) -> usize {
        let guard = match self.dialers.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.len()
    }

    /// Whether no named outbound is configured.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The built-in `direct` outbound dialer: resolves the target and dials it without a proxy.
///
/// A policy can use this as its final route while still rejecting, egressing or balancing
/// other flows. Named direct outbounds can carry a fixed egress (source address, interface
/// or mark); a per-flow `Egress` action overrides matching fields.
#[derive(Debug, Clone, Default)]
pub struct DirectDialer {
    egress: Egress,
}

impl DirectDialer {
    /// Build a direct dialer with no fixed egress options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a direct dialer with fixed egress options.
    pub fn with_egress(egress: Egress) -> Self {
        Self { egress }
    }
}

impl OutboundDialer for DirectDialer {
    fn dial(&self, target: Target, egress: Egress) -> OutboundDialFuture<'_> {
        let merged = Egress {
            source: egress.source.or(self.egress.source),
            interface: egress.interface.or_else(|| self.egress.interface.clone()),
            mark: egress.mark.or(self.egress.mark),
        };
        Box::pin(async move {
            let address = resolve_target(&target).await?;
            let options = TcpOptions {
                bind: merged.source,
                interface: merged.interface,
                mark: merged.mark,
                ..TcpOptions::default()
            };
            dial(address, options).await
        })
    }
}

/// A client's limits, enforced when it authenticates and while flows run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientLimits {
    /// Traffic allowance in bytes; `0` means unlimited.
    pub total_bytes: u64,
    /// Traffic recorded before this process started.
    pub used_bytes: u64,
    /// Expiry time, Unix seconds.
    pub expires_at: Option<i64>,
    /// Maximum distinct source addresses active at once; `0` means unlimited.
    pub ip_limit: u32,
}

/// One credential an inbound accepts, optionally attributed to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Client identifier for accounting; `None` is the inbound's shared credential.
    pub client: Option<String>,
    /// Password the client presents.
    pub password: String,
    /// Limits for this credential, when it belongs to a client.
    pub limits: Option<ClientLimits>,
}

/// What an inbound speaks.
#[derive(Debug, Clone)]
pub enum Protocol {
    /// Trojan, accepting any of several credentials (inbound plus enabled clients).
    Trojan {
        /// Credentials any one of which authenticates a client.
        credentials: Vec<Credential>,
    },
}

/// Callback invoked when a client-authenticated flow closes: `(email, up, down)`.
pub type TrafficCallback = Arc<dyn Fn(&str, u64, u64) + Send + Sync>;

/// One inbound's configuration.
#[derive(Clone)]
pub struct InboundConfig {
    /// Stable tag, used in logs and counters.
    pub tag: String,
    /// Protocol and its credential.
    pub protocol: Protocol,
    /// Address to listen on; port `0` lets the kernel choose.
    pub listen: SocketAddr,
    /// Where unauthenticated connections are replayed, if anywhere.
    pub fallback: Option<SocketAddr>,
    /// Called after a client-authenticated flow closes with the client's email and both
    /// byte counts, so the caller can persist usage.
    pub on_client_traffic: Option<TrafficCallback>,
    /// Server routing policy; `None` dials every authenticated CONNECT directly.
    pub routing: Option<Arc<HotServerRouter>>,
    /// Named outbound dialers referenced by `Route` rules and balancer members.
    pub outbounds: Arc<OutboundRegistry>,
}

/// TLS transport to negotiate before parsing an inbound's application protocol.
pub enum InboundSecurity {
    /// TLS with a configured certificate.
    Certificate(TlsServerConfig),
    /// REALITY with a listener-specific authentication policy and fallback.
    Reality {
        /// REALITY credentials and policy.
        config: RealityServerConfig,
        /// Destination for unauthenticated input, selected by the operator.
        fallback: SocketAddr,
    },
}

impl std::fmt::Debug for InboundConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InboundConfig")
            .field("tag", &self.tag)
            .field("protocol", &self.protocol)
            .field("listen", &self.listen)
            .field("fallback", &self.fallback)
            .field(
                "on_client_traffic",
                &self.on_client_traffic.as_ref().map(|_| "<callback>"),
            )
            .field("routing", &self.routing.is_some())
            .field("outbounds", &self.outbounds.len())
            .finish()
    }
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

/// Whether a client credential may open a connection now.
fn credential_allowed(limits: Option<ClientLimits>, client: Option<&str>, meter: &Meter) -> bool {
    let Some(limits) = limits else {
        return true;
    };
    if limits
        .expires_at
        .is_some_and(|expires_at| current_unix_seconds() >= expires_at)
    {
        return false;
    }
    if limits.total_bytes == 0 {
        return true;
    }
    let used_in_process = client.map_or(0, |client| meter.client_bytes(client));
    limits.used_bytes.saturating_add(used_in_process) < limits.total_bytes
}

fn expiry_deadline(limits: Option<ClientLimits>) -> Option<tokio::time::Instant> {
    let expires = limits?.expires_at?;
    let expires_at = UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(expires).ok()?))?;
    let remaining = expires_at
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO);
    Some(tokio::time::Instant::now() + remaining)
}

fn remaining_bytes(
    limits: Option<ClientLimits>,
    client: Option<&str>,
    meter: &Meter,
) -> Option<usize> {
    let limits = limits?;
    if limits.total_bytes == 0 {
        return None;
    }
    let used = limits
        .used_bytes
        .saturating_add(client.map_or(0, |client| meter.client_bytes(client)));
    let remaining = limits.total_bytes.saturating_sub(used);
    Some(usize::try_from(remaining).unwrap_or(usize::MAX))
}

/// Copy in both directions until both sides close, the client's byte allowance is reached,
/// or its expiry time passes while the flow is still open.
async fn relay_client_flow<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    upstream: &mut TcpStream,
    meter: &Meter,
    client: Option<&str>,
    limits: Option<ClientLimits>,
) -> io::Result<(u64, u64)> {
    let (mut client_read, mut client_write) = tokio::io::split(&mut *stream);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(&mut *upstream);
    let mut client_buffer = vec![0_u8; 16 * 1024];
    let mut upstream_buffer = vec![0_u8; 16 * 1024];
    let mut up = 0_u64;
    let mut down = 0_u64;
    let mut client_eof = false;
    let mut upstream_eof = false;
    let deadline = expiry_deadline(limits);

    loop {
        if client_eof && upstream_eof {
            break;
        }
        let remaining = remaining_bytes(limits, client, meter);
        if matches!(remaining, Some(0)) {
            break;
        }
        let client_len =
            remaining.map_or(client_buffer.len(), |limit| limit.min(client_buffer.len()));
        let upstream_len = remaining.map_or(upstream_buffer.len(), |limit| {
            limit.min(upstream_buffer.len())
        });
        let sleep = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            result = client_read.read(&mut client_buffer[..client_len]), if !client_eof => {
                let read = result?;
                if read == 0 {
                    client_eof = true;
                    let _ = upstream_write.shutdown().await;
                } else {
                    upstream_write.write_all(&client_buffer[..read]).await?;
                    meter.record_flow(client, read as u64, 0);
                    up = up.saturating_add(read as u64);
                }
            }
            result = upstream_read.read(&mut upstream_buffer[..upstream_len]), if !upstream_eof => {
                let read = result?;
                if read == 0 {
                    upstream_eof = true;
                    let _ = client_write.shutdown().await;
                } else {
                    client_write.write_all(&upstream_buffer[..read]).await?;
                    meter.record_flow(client, 0, read as u64);
                    down = down.saturating_add(read as u64);
                }
            }
            _ = sleep => break,
        }
    }
    Ok((up, down))
}

/// A listening inbound.
pub struct RunningInbound {
    address: SocketAddr,
    meter: Arc<Meter>,
    task: JoinHandle<()>,
}

impl RunningInbound {
    /// The address actually bound.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The counters.
    pub fn meter(&self) -> Arc<Meter> {
        Arc::clone(&self.meter)
    }

    /// Stop accepting and drop in-flight connections.
    pub fn stop(self) {
        self.task.abort();
    }
}

impl Drop for RunningInbound {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Bind an inbound and start accepting.
///
/// # Errors
///
/// Returns the bind error when the address is unavailable.
pub async fn start(config: InboundConfig) -> io::Result<RunningInbound> {
    bind_inbound(config, None).await
}

/// Bind a Trojan inbound that requires TLS before accepting its protocol header.
///
/// # Errors
/// Refuses a fallback that loops back to the listener and returns bind errors.
pub async fn start_secure(
    config: InboundConfig,
    security: InboundSecurity,
) -> io::Result<RunningInbound> {
    if let InboundSecurity::Reality { fallback, .. } = &security {
        if fallback.port() == 0 || fallback.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "REALITY fallback requires a destination address and port",
            ));
        }
        if fallback.port() == config.listen.port()
            && (fallback.ip() == config.listen.ip()
                || (config.listen.ip().is_unspecified() && fallback.ip().is_loopback()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "REALITY fallback overlaps the listener",
            ));
        }
    }
    bind_inbound(config, Some(Arc::new(security))).await
}

async fn bind_inbound(
    config: InboundConfig,
    security: Option<Arc<InboundSecurity>>,
) -> io::Result<RunningInbound> {
    let listener = TcpListener::bind(config.listen).await?;
    let address = listener.local_addr()?;
    let meter = Arc::new(Meter::default());
    let config = Arc::new(config);
    let task_meter = Arc::clone(&meter);

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let config = Arc::clone(&config);
            let meter = Arc::clone(&task_meter);
            let security = security.clone();
            tokio::spawn(async move {
                if let Err(error) =
                    serve_inbound_connection(stream, peer, &config, &meter, security.as_deref())
                        .await
                {
                    eprintln!("ordonnanz-server-core: {}: {error}", config.tag);
                }
            });
        }
    });

    Ok(RunningInbound {
        address,
        meter,
        task,
    })
}

async fn serve_inbound_connection(
    stream: TcpStream,
    peer: SocketAddr,
    config: &InboundConfig,
    meter: &Meter,
    security: Option<&InboundSecurity>,
) -> io::Result<()> {
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    match security {
        None => serve_connection(stream, peer, config, meter, true).await,
        Some(InboundSecurity::Certificate(tls_config)) => {
            let (stream, _) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, tls::accept(stream, tls_config))
                    .await?
                    .map_err(io::Error::other)?;
            serve_connection(stream, peer, config, meter, false).await
        }
        Some(InboundSecurity::Reality {
            config: tls_config,
            fallback,
        }) => {
            let accepted =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, tls::accept_reality(stream, tls_config))
                    .await?
                    .map_err(io::Error::other)?;
            match accepted {
                RealityAccept::Authenticated { stream, .. } => {
                    serve_connection(stream, peer, config, meter, false).await
                }
                RealityAccept::Fallback { mut stream, prefix } => {
                    meter.rejected.fetch_add(1, Ordering::Relaxed);
                    relay_to_fallback(&mut stream, *fallback, &prefix, meter).await
                }
            }
        }
    }
}

async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    config: &InboundConfig,
    meter: &Meter,
    legacy_trojan_ack: bool,
) -> io::Result<()> {
    match &config.protocol {
        Protocol::Trojan { credentials } => {
            let passwords: Vec<String> = credentials
                .iter()
                .map(|credential| credential.password.clone())
                .collect();
            match trojan::server_handshake_matching(&mut stream, &passwords).await? {
                IndexedHandshake::Authenticated {
                    request,
                    credential,
                } => {
                    let entry = credentials.get(credential);
                    let client = entry.and_then(|entry| entry.client.as_deref());
                    let limits = entry.and_then(|entry| entry.limits);
                    if !credential_allowed(limits, client, meter) {
                        meter.rejected.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    let mut egress = Egress::default();
                    let mut named_outbound: Option<Arc<dyn OutboundDialer>> = None;
                    if request.command == Command::Connect {
                        if let Some(hot) = &config.routing {
                            let routing = hot.snapshot();
                            let query = ServerQuery {
                                user: client,
                                inbound: Some(config.tag.as_str()),
                                domain: match &request.target.host {
                                    Host::Domain(name) => Some(name.as_str()),
                                    _ => None,
                                },
                                ip: match &request.target.host {
                                    Host::Ipv4(address) => Some(std::net::IpAddr::V4(*address)),
                                    Host::Ipv6(address) => Some(std::net::IpAddr::V6(*address)),
                                    Host::Domain(_) => None,
                                },
                                network: Network::Tcp,
                            };
                            let outbound_tag = match routing.decide(&query).outcome {
                                ServerOutcome::Egress { egress: name } => {
                                    match routing.egress(&name) {
                                        Some(settings) => egress = settings.clone(),
                                        None => {
                                            meter.rejected.fetch_add(1, Ordering::Relaxed);
                                            return Ok(());
                                        }
                                    }
                                    None
                                }
                                ServerOutcome::Route { outbound } => Some(outbound),
                                ServerOutcome::Balancer { member, .. } => Some(member),
                                ServerOutcome::Reject | ServerOutcome::Unavailable { .. } => {
                                    meter.rejected.fetch_add(1, Ordering::Relaxed);
                                    return Ok(());
                                }
                            };
                            if let Some(tag) = outbound_tag {
                                let dialer = match routing.named_outbounds() {
                                    Some(outbounds) => outbounds.get(&tag).map(|fixed| {
                                        Arc::new(DirectDialer::with_egress(fixed.clone()))
                                            as Arc<dyn OutboundDialer>
                                    }),
                                    None => config.outbounds.get(&tag),
                                };
                                match dialer {
                                    Some(dialer) => named_outbound = Some(dialer),
                                    None if tag == "direct" => named_outbound = None,
                                    None => {
                                        meter.rejected.fetch_add(1, Ordering::Relaxed);
                                        return Ok(());
                                    }
                                }
                            }
                        }
                    }
                    let Some(_online) = meter.try_track_online(
                        client,
                        peer.ip(),
                        limits.map_or(0, |limits| limits.ip_limit),
                    ) else {
                        meter.rejected.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    };
                    meter.record_connection(client);
                    match request.command {
                        Command::Connect => {
                            let dialer = named_outbound.or_else(|| config.outbounds.get("direct"));
                            let dialer: Arc<dyn OutboundDialer> = match dialer {
                                Some(dialer) => dialer,
                                None => Arc::new(DirectDialer::new()),
                            };
                            let mut upstream = dialer.dial(request.target.clone(), egress).await?;
                            if legacy_trojan_ack {
                                // Preserve the application acknowledgement used by existing plaintext callers.
                                trojan::server_accept(&mut stream).await?;
                            }
                            let (up, down) = relay_client_flow(
                                &mut stream,
                                &mut upstream,
                                meter,
                                client,
                                limits,
                            )
                            .await?;
                            if let (Some(callback), Some(email)) =
                                (&config.on_client_traffic, client)
                            {
                                callback(email, up, down);
                            }
                        }
                        Command::UdpAssociate => {
                            // The datagram path is not implemented; refuse rather than pretend.
                            meter.rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                IndexedHandshake::Rejected { buffered } => {
                    meter.rejected.fetch_add(1, Ordering::Relaxed);
                    if let Some(fallback) = config.fallback {
                        relay_to_fallback(&mut stream, fallback, &buffered, meter).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn resolve_target(target: &Target) -> io::Result<SocketAddr> {
    match &target.host {
        Host::Ipv4(address) => Ok(SocketAddr::new((*address).into(), target.port)),
        Host::Ipv6(address) => Ok(SocketAddr::new((*address).into(), target.port)),
        Host::Domain(name) => tokio::net::lookup_host((name.as_str(), target.port))
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "target did not resolve")),
    }
}

async fn relay_to_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    fallback: SocketAddr,
    buffered: &[u8],
    meter: &Meter,
) -> io::Result<()> {
    let mut upstream = TcpStream::connect(fallback).await?;
    if !buffered.is_empty() {
        upstream.write_all(buffered).await?;
        meter.up.fetch_add(buffered.len() as u64, Ordering::Relaxed);
    }
    let (up, down) = copy_bidirectional(client, &mut upstream).await?;
    meter.up.fetch_add(up, Ordering::Relaxed);
    meter.down.fetch_add(down, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_ip_limit_counts_distinct_addresses_and_frees_slots() {
        let meter = Meter::default();
        let first: IpAddr = "192.0.2.1".parse().expect("fixture address");
        let second: IpAddr = "192.0.2.2".parse().expect("fixture address");

        let first_connection = meter
            .try_track_online(Some("alice@example"), first, 1)
            .expect("first address fits");
        let same_address = meter
            .try_track_online(Some("alice@example"), first, 1)
            .expect("the same address may open another connection");
        assert!(
            meter
                .try_track_online(Some("alice@example"), second, 1)
                .is_none(),
            "a second distinct address is refused at the limit"
        );
        assert_eq!(meter.online_clients().get("alice@example"), Some(&2));
        assert_eq!(
            meter.online_addresses().get("alice@example"),
            Some(&vec![first])
        );

        drop(first_connection);
        drop(same_address);
        assert!(meter.online_clients().is_empty());
        assert!(meter.online_addresses().is_empty());
        let second_connection = meter
            .try_track_online(Some("alice@example"), second, 1)
            .expect("the freed slot accepts the new address");
        drop(second_connection);

        let unlimited = meter
            .try_track_online(Some("bob@example"), first, 0)
            .expect("zero ip_limit is unlimited");
        let unlimited_other = meter
            .try_track_online(Some("bob@example"), second, 0)
            .expect("zero ip_limit allows another address");
        assert_eq!(
            meter.online_addresses().get("bob@example").map(Vec::len),
            Some(2)
        );
        drop(unlimited);
        drop(unlimited_other);
        let _ = meter
            .try_track_online(None, first, 1)
            .expect("shared credentials have no client IP limit");
    }
}
