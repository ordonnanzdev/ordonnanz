//! Best-effort local process attribution for client-side socket tuples.
//!
//! Invariants: lookups are read-only, local-only and never carry packet payloads, command
//! lines or credentials. A miss, permission failure or unsupported platform returns an
//! explicit attribution outcome instead of guessing from ports or destinations. Every
//! platform adapter accepts injectable socket/process tables so tests stay hermetic.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::MacosProcessTable;
#[cfg(any(target_os = "windows", test))]
mod windows;

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(2);
const DEFAULT_OWNER_CACHE_CAPACITY: usize = 512;
const DEFAULT_PROCESS_CACHE_CAPACITY: usize = 256;
const EXCLUDED_PROCESS_NAMES: &[&str] = &["ordonnanzd", "ordonnanz-helper", "ordonnanz-desktop"];

/// Transport protocol of the client-side socket tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketTransport {
    /// Stream socket (TCP).
    Tcp,
    /// Datagram socket (UDP).
    Udp,
}

/// Resolved local application identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Human-readable application or executable name.
    pub name: String,
    /// Full executable path, when the OS exposes it.
    pub executable_path: Option<String>,
    /// Bundle or package identifier, when known.
    pub bundle_id: Option<String>,
    /// Process identifier at lookup time.
    pub pid: u32,
}

/// Why a lookup did not resolve to an application identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionMiss {
    /// No socket table row matched the client-side tuple.
    NoMatchingSocket,
    /// A socket owner PID was found but its process identity was unavailable.
    ProcessMissing,
    /// The OS denied access to the socket or process tables.
    PermissionDenied,
    /// The socket belongs to the daemon, helper, desktop host or lookup process.
    ExcludedProcess,
    /// Another platform lookup error occurred.
    LookupFailed,
}

/// Result of one best-effort lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributionOutcome {
    /// A concrete process identity was resolved.
    Resolved(ProcessIdentity),
    /// The lookup completed without a usable identity and records why.
    Unknown(AttributionMiss),
    /// This platform has no process attribution adapter.
    Unsupported,
}

impl AttributionOutcome {
    /// Distinguish an explicit unsupported result from an ordinary miss.
    pub fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported)
    }
}

/// Failure reported by an injectable socket or process table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionTableError {
    /// The table could not be read because the caller lacks permission.
    PermissionDenied,
    /// The table is not available on this platform.
    Unavailable,
    /// The table read failed for another reason.
    Failed,
}

/// Socket-to-owner table seam shared by platform adapters and injected tests.
pub trait SocketOwnerTable: Send + Sync {
    /// Return the PID owning the matching client-side socket, if any.
    fn owner_pid(
        &self,
        transport: SocketTransport,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, AttributionTableError>;
}

/// PID-to-identity table seam shared by platform adapters and injected tests.
pub trait ProcessIdentityTable: Send + Sync {
    /// Return the identity for one PID, if the process is still present.
    fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError>;
}

/// Short-lived bounded cache for owner and process lookups.
struct TtlCache<K, V> {
    entries: HashMap<K, (V, Instant)>,
    capacity: usize,
    ttl: Duration,
}

impl<K: Eq + std::hash::Hash + Clone, V> TtlCache<K, V> {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
            ttl,
        }
    }

    fn get(&mut self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        let (value, inserted) = self.entries.get(key)?;
        if inserted.elapsed() >= self.ttl {
            self.entries.remove(key);
            return None;
        }
        Some(value.clone())
    }

    fn insert(&mut self, key: K, value: V) {
        if self.ttl.is_zero() {
            return;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, inserted))| *inserted)
                .map(|(existing, _)| existing.clone());
            // The cloned key ends the immutable borrow before removal.
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (value, Instant::now()));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OwnerKey {
    transport: SocketTransport,
    local: SocketAddr,
    remote: SocketAddr,
}

/// Best-effort resolver backed by injectable OS socket and process tables.
pub struct AttributionResolver {
    sockets: Arc<dyn SocketOwnerTable>,
    processes: Arc<dyn ProcessIdentityTable>,
    supported: bool,
    excluded_pids: BTreeSet<u32>,
    excluded_names: BTreeSet<String>,
    owner_cache: Mutex<TtlCache<OwnerKey, u32>>,
    process_cache: Mutex<TtlCache<u32, ProcessIdentity>>,
}

impl AttributionResolver {
    /// Build a supported resolver with default exclusions and short-lived caches.
    pub fn new(
        sockets: Arc<dyn SocketOwnerTable>,
        processes: Arc<dyn ProcessIdentityTable>,
    ) -> Self {
        let mut excluded_pids = BTreeSet::new();
        excluded_pids.insert(std::process::id());
        Self {
            sockets,
            processes,
            supported: true,
            excluded_pids,
            excluded_names: EXCLUDED_PROCESS_NAMES
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect(),
            owner_cache: Mutex::new(TtlCache::new(
                DEFAULT_OWNER_CACHE_CAPACITY,
                DEFAULT_CACHE_TTL,
            )),
            process_cache: Mutex::new(TtlCache::new(
                DEFAULT_PROCESS_CACHE_CAPACITY,
                DEFAULT_CACHE_TTL,
            )),
        }
    }

    /// Build a resolver that always reports attribution as unsupported.
    pub fn unsupported() -> Self {
        let mut resolver = Self::new(Arc::new(UnsupportedTable), Arc::new(UnsupportedTable));
        resolver.supported = false;
        resolver
    }

    /// Override the short-lived cache TTL; zero disables caching.
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.owner_cache = Mutex::new(TtlCache::new(DEFAULT_OWNER_CACHE_CAPACITY, ttl));
        self.process_cache = Mutex::new(TtlCache::new(DEFAULT_PROCESS_CACHE_CAPACITY, ttl));
        self
    }

    /// Add one PID to the daemon/helper/desktop exclusion set.
    pub fn exclude_pid(mut self, pid: u32) -> Self {
        self.excluded_pids.insert(pid);
        self
    }

    /// Add one executable lifecycle name to the exclusion set.
    pub fn exclude_process_name(mut self, name: impl Into<String>) -> Self {
        self.excluded_names.insert(name.into().to_ascii_lowercase());
        self
    }

    /// Whether this platform adapter can perform process attribution.
    pub fn supported(&self) -> bool {
        self.supported
    }

    /// Resolve the application identity for one client-side socket tuple.
    pub fn resolve(
        &self,
        transport: SocketTransport,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> AttributionOutcome {
        if !self.supported {
            return AttributionOutcome::Unsupported;
        }
        let local = normalize_socket_addr(local);
        let remote = normalize_socket_addr(remote);
        let key = OwnerKey {
            transport,
            local,
            remote,
        };
        let pid = match self.owner_pid(key) {
            Ok(Some(pid)) => pid,
            Ok(None) => return AttributionOutcome::Unknown(AttributionMiss::NoMatchingSocket),
            Err(error) => return AttributionOutcome::Unknown(map_table_error(error)),
        };
        if self.excluded_pids.contains(&pid) {
            return AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess);
        }
        let identity = match self.process_identity(pid) {
            Ok(Some(identity)) => identity,
            Ok(None) => return AttributionOutcome::Unknown(AttributionMiss::ProcessMissing),
            Err(error) => return AttributionOutcome::Unknown(map_table_error(error)),
        };
        if self.is_excluded_identity(&identity) {
            return AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess);
        }
        AttributionOutcome::Resolved(identity)
    }

    fn owner_pid(&self, key: OwnerKey) -> Result<Option<u32>, AttributionTableError> {
        {
            let mut cache = lock_cache(&self.owner_cache);
            if let Some(pid) = cache.get(&key) {
                return Ok(Some(pid));
            }
        }
        let pid = self
            .sockets
            .owner_pid(key.transport, key.local, key.remote)?;
        if let Some(pid) = pid {
            let mut cache = lock_cache(&self.owner_cache);
            cache.insert(key, pid);
        }
        Ok(pid)
    }

    fn process_identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
        {
            let mut cache = lock_cache(&self.process_cache);
            if let Some(identity) = cache.get(&pid) {
                return Ok(Some(identity));
            }
        }
        let identity = self.processes.identity(pid)?;
        if let Some(identity) = &identity {
            let mut cache = lock_cache(&self.process_cache);
            cache.insert(pid, identity.clone());
        }
        Ok(identity)
    }

    fn is_excluded_identity(&self, identity: &ProcessIdentity) -> bool {
        if self.excluded_pids.contains(&identity.pid) {
            return true;
        }
        if self
            .excluded_names
            .contains(&normalize_process_name(&identity.name))
        {
            return true;
        }
        if let Some(path) = &identity.executable_path {
            if let Some(file_name) = process_file_name(path) {
                if self
                    .excluded_names
                    .contains(&normalize_process_name(file_name))
                {
                    return true;
                }
            }
        }
        false
    }
}

impl Default for AttributionResolver {
    fn default() -> Self {
        default_resolver()
    }
}

fn map_table_error(error: AttributionTableError) -> AttributionMiss {
    match error {
        AttributionTableError::PermissionDenied => AttributionMiss::PermissionDenied,
        AttributionTableError::Unavailable | AttributionTableError::Failed => {
            AttributionMiss::LookupFailed
        }
    }
}

fn lock_cache<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Normalize IPv4-mapped IPv6 endpoints so table comparisons are stable.
pub fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => SocketAddr::new(IpAddr::V6(*v6.ip()), v6.port()),
        },
    }
}

fn normalize_process_name(raw: &str) -> String {
    let lowered = raw.trim().to_ascii_lowercase();
    lowered.strip_suffix(".exe").unwrap_or(&lowered).to_string()
}

/// Extract the final path segment for both Unix and Windows separators so injected Windows
/// paths behave the same in host tests and on Windows.
pub(crate) fn process_file_name(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

/// Compare two endpoints by IP and port, ignoring IPv6 flow/scope metadata.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "windows")),
    allow(dead_code)
)]
pub(crate) fn same_endpoint(left: SocketAddr, right: SocketAddr) -> bool {
    let left = normalize_socket_addr(left);
    let right = normalize_socket_addr(right);
    left.port() == right.port() && left.ip() == right.ip()
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "windows")),
    allow(dead_code)
)]
pub(crate) fn is_unspecified_endpoint(address: SocketAddr) -> bool {
    let address = normalize_socket_addr(address);
    address.port() == 0
        && match address.ip() {
            IpAddr::V4(ip) => ip == Ipv4Addr::UNSPECIFIED,
            IpAddr::V6(ip) => ip == Ipv6Addr::UNSPECIFIED,
        }
}

/// Whether a socket row with row_local/row_remote matches the looked-up tuple.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
pub(crate) fn socket_tuple_matches(
    row_local: SocketAddr,
    row_remote: SocketAddr,
    local: SocketAddr,
    remote: SocketAddr,
    allow_unspecified_remote: bool,
) -> bool {
    same_endpoint(row_local, local)
        && (same_endpoint(row_remote, remote)
            || (allow_unspecified_remote && is_unspecified_endpoint(row_remote)))
}

struct UnsupportedTable;

impl SocketOwnerTable for UnsupportedTable {
    fn owner_pid(
        &self,
        _transport: SocketTransport,
        _local: SocketAddr,
        _remote: SocketAddr,
    ) -> Result<Option<u32>, AttributionTableError> {
        Err(AttributionTableError::Unavailable)
    }
}

impl ProcessIdentityTable for UnsupportedTable {
    fn identity(&self, _pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
        Err(AttributionTableError::Unavailable)
    }
}

/// Whether the current platform provides a process attribution adapter.
pub fn attribution_supported() -> bool {
    cfg!(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows"
    ))
}

/// Build the current platform's attribution resolver.
pub fn default_resolver() -> AttributionResolver {
    #[cfg(target_os = "macos")]
    {
        AttributionResolver::new(
            Arc::new(macos::MacosSocketTable::new()),
            Arc::new(macos::MacosProcessTable),
        )
    }
    #[cfg(target_os = "linux")]
    {
        AttributionResolver::new(
            Arc::new(linux::LinuxSocketTable::new()),
            Arc::new(linux::LinuxProcessTable::new()),
        )
    }
    #[cfg(target_os = "windows")]
    {
        AttributionResolver::new(
            Arc::new(windows::WindowsSocketTable::new()),
            Arc::new(windows::WindowsProcessTable::new()),
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        AttributionResolver::unsupported()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeSockets {
        owner: Mutex<Result<Option<u32>, AttributionTableError>>,
        calls: AtomicUsize,
    }

    impl Default for FakeSockets {
        fn default() -> Self {
            Self {
                owner: Mutex::new(Ok(None)),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl SocketOwnerTable for FakeSockets {
        fn owner_pid(
            &self,
            _transport: SocketTransport,
            _local: SocketAddr,
            _remote: SocketAddr,
        ) -> Result<Option<u32>, AttributionTableError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.owner.lock().expect("fake owner lock")
        }
    }

    struct FakeProcesses {
        identity: Mutex<Result<Option<ProcessIdentity>, AttributionTableError>>,
        calls: AtomicUsize,
    }

    impl Default for FakeProcesses {
        fn default() -> Self {
            Self {
                identity: Mutex::new(Ok(None)),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl ProcessIdentityTable for FakeProcesses {
        fn identity(&self, _pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.identity.lock().expect("fake identity lock").clone()
        }
    }

    fn endpoint(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), port)
    }

    fn fake_identity(pid: u32, name: &str, path: &str) -> ProcessIdentity {
        ProcessIdentity {
            name: name.to_string(),
            executable_path: Some(path.to_string()),
            bundle_id: Some("org.example.app".to_string()),
            pid,
        }
    }

    #[test]
    fn injected_tables_resolve_identity_and_cache_process_lookups() {
        let sockets = Arc::new(FakeSockets::default());
        *sockets.owner.lock().expect("owner") = Ok(Some(4242));
        let processes = Arc::new(FakeProcesses::default());
        *processes.identity.lock().expect("identity") =
            Ok(Some(fake_identity(4242, "Example", "/opt/example/Example")));
        let resolver =
            AttributionResolver::new(Arc::clone(&sockets) as _, Arc::clone(&processes) as _);
        let outcome = resolver.resolve(SocketTransport::Tcp, endpoint(40_000), endpoint(443));
        match outcome {
            AttributionOutcome::Resolved(identity) => {
                assert_eq!(identity.name, "Example");
                assert_eq!(
                    identity.executable_path.as_deref(),
                    Some("/opt/example/Example")
                );
                assert_eq!(identity.bundle_id.as_deref(), Some("org.example.app"));
                assert_eq!(identity.pid, 4242);
            }
            other => panic!("expected resolved identity, got {other:?}"),
        }
        *sockets.owner.lock().expect("owner") = Ok(Some(4242));
        let second = resolver.resolve(SocketTransport::Tcp, endpoint(40_001), endpoint(443));
        assert!(matches!(second, AttributionOutcome::Resolved(_)));
        assert_eq!(processes.calls.load(Ordering::SeqCst), 1);
        assert_eq!(sockets.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn misses_permission_failures_and_exclusions_are_explicit() {
        let sockets = Arc::new(FakeSockets::default());
        let processes = Arc::new(FakeProcesses::default());
        let resolver =
            AttributionResolver::new(Arc::clone(&sockets) as _, Arc::clone(&processes) as _);

        *sockets.owner.lock().expect("owner") = Ok(None);
        assert_eq!(
            resolver.resolve(SocketTransport::Udp, endpoint(1), endpoint(2)),
            AttributionOutcome::Unknown(AttributionMiss::NoMatchingSocket)
        );

        *sockets.owner.lock().expect("owner") = Err(AttributionTableError::PermissionDenied);
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(1), endpoint(2)),
            AttributionOutcome::Unknown(AttributionMiss::PermissionDenied)
        );

        *sockets.owner.lock().expect("owner") = Err(AttributionTableError::Failed);
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(1), endpoint(2)),
            AttributionOutcome::Unknown(AttributionMiss::LookupFailed)
        );

        *sockets.owner.lock().expect("owner") = Ok(Some(4242));
        *processes.identity.lock().expect("identity") = Ok(None);
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(3), endpoint(4)),
            AttributionOutcome::Unknown(AttributionMiss::ProcessMissing)
        );

        *processes.identity.lock().expect("identity") =
            Err(AttributionTableError::PermissionDenied);
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(5), endpoint(6)),
            AttributionOutcome::Unknown(AttributionMiss::PermissionDenied)
        );

        *processes.identity.lock().expect("identity") =
            Ok(Some(fake_identity(4242, "Example", "/opt/example/Example")));
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(7), endpoint(8)),
            AttributionOutcome::Resolved(fake_identity(4242, "Example", "/opt/example/Example"))
        );
    }

    #[test]
    fn self_and_lifecycle_processes_are_excluded_without_guessing() {
        let sockets = Arc::new(FakeSockets::default());
        let processes = Arc::new(FakeProcesses::default());
        *sockets.owner.lock().expect("owner") = Ok(Some(77));
        *processes.identity.lock().expect("identity") =
            Ok(Some(fake_identity(77, "Example", "/opt/example/Example")));
        let resolver =
            AttributionResolver::new(Arc::clone(&sockets) as _, Arc::clone(&processes) as _)
                .exclude_pid(77);
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(1), endpoint(2)),
            AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
        );
        assert_eq!(processes.calls.load(Ordering::SeqCst), 0);

        *sockets.owner.lock().expect("owner") = Ok(Some(std::process::id()));
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(3), endpoint(4)),
            AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
        );

        *sockets.owner.lock().expect("owner") = Ok(Some(88));
        *processes.identity.lock().expect("identity") = Ok(Some(fake_identity(
            88,
            "ordonnanz-desktop",
            "/Applications/App.app/Contents/MacOS/ordonnanz-desktop",
        )));
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(5), endpoint(6)),
            AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
        );

        *sockets.owner.lock().expect("owner") = Ok(Some(89));
        *processes.identity.lock().expect("identity") = Ok(Some(fake_identity(
            89,
            "OrdonnanzD.EXE",
            r"C:\Program Files\Ordonnanz\OrdonnanzD.EXE",
        )));
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(7), endpoint(8)),
            AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
        );
    }

    #[test]
    fn unsupported_platform_never_runs_tables() {
        let resolver = AttributionResolver::unsupported();
        assert!(!resolver.supported());
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, endpoint(1), endpoint(2)),
            AttributionOutcome::Unsupported
        );
    }

    #[test]
    fn cache_respects_zero_ttl_and_bounds_entries() {
        let mut cache = TtlCache::new(2, Duration::from_secs(30));
        cache.insert(1_u32, "a");
        cache.insert(2_u32, "b");
        cache.insert(3_u32, "c");
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.get(&3), Some("c"));
        let mut disabled = TtlCache::new(4, Duration::ZERO);
        disabled.insert(1_u32, "a");
        assert_eq!(disabled.get(&1), None);
    }

    #[test]
    fn socket_tuple_matching_handles_ipv4_mapped_and_unspecified_remote() {
        let local: SocketAddr = "10.0.0.2:40000".parse().expect("local");
        let remote: SocketAddr = "203.0.113.10:443".parse().expect("remote");
        assert!(socket_tuple_matches(local, remote, local, remote, false));
        let mapped_local: SocketAddr = "[::ffff:10.0.0.2]:40000".parse().expect("mapped");
        assert!(socket_tuple_matches(
            mapped_local,
            remote,
            local,
            remote,
            false
        ));
        let unspecified: SocketAddr = "0.0.0.0:0".parse().expect("unspecified");
        assert!(socket_tuple_matches(
            local,
            unspecified,
            local,
            remote,
            true
        ));
        assert!(!socket_tuple_matches(
            local,
            unspecified,
            local,
            remote,
            false
        ));
        assert!(!socket_tuple_matches(
            local,
            remote,
            endpoint(40001),
            remote,
            false
        ));
        assert!(!is_unspecified_endpoint(endpoint(0)));
    }
}
