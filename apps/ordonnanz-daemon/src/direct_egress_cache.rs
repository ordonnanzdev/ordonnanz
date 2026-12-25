//! Coalesced caches for Windows direct-egress interface and source lookups.
//!
//! Invariants: each cache serializes refreshes so concurrent flows share one OS query;
//! successful interface lookups are reused for a short TTL; failed interface and source
//! lookups are reused for a bounded backoff so a slow or timing-out PowerShell command
//! cannot be relaunched for every flow.

use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a successful physical-interface lookup stays fresh.
pub(crate) const INTERFACE_TTL: Duration = Duration::from_secs(5);
/// How long a failed interface or source lookup is reused before retrying.
pub(crate) const FAILURE_TTL: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct CachedFailure {
    kind: io::ErrorKind,
    message: String,
    failed_at: Instant,
}

impl CachedFailure {
    fn from_error(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
            failed_at: Instant::now(),
        }
    }

    fn to_error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }

    fn is_fresh(&self, backoff: Duration, now: Instant) -> bool {
        now.saturating_duration_since(self.failed_at) < backoff
    }
}

#[derive(Debug)]
struct CachedInterface {
    interface: String,
    resolved_at: Instant,
}

#[derive(Debug, Default)]
struct InterfaceState {
    current: Option<CachedInterface>,
    failure: Option<CachedFailure>,
}

#[derive(Debug)]
struct SourceEntry {
    interface: String,
    ipv6: bool,
    result: Result<IpAddr, CachedFailure>,
}

/// Shared lookup cache for one Windows direct-egress instance.
#[derive(Debug)]
pub(crate) struct DirectEgressLookup {
    interface_ttl: Duration,
    failure_ttl: Duration,
    interface: Mutex<InterfaceState>,
    sources: Mutex<Vec<SourceEntry>>,
}

impl Default for DirectEgressLookup {
    fn default() -> Self {
        Self::new(INTERFACE_TTL, FAILURE_TTL)
    }
}

impl DirectEgressLookup {
    fn new(interface_ttl: Duration, failure_ttl: Duration) -> Self {
        Self {
            interface_ttl,
            failure_ttl,
            interface: Mutex::new(InterfaceState::default()),
            sources: Mutex::new(Vec::new()),
        }
    }

    /// Resolve the physical default interface, coalescing concurrent callers and caching
    /// successful results for the interface TTL and failures for the failure backoff.
    pub(crate) fn interface(
        &self,
        lookup: impl FnOnce() -> io::Result<String>,
    ) -> io::Result<String> {
        let mut state = self
            .interface
            .lock()
            .map_err(|_| io::Error::other("direct interface cache lock is poisoned"))?;
        let now = Instant::now();
        if let Some(current) = &state.current {
            if now.saturating_duration_since(current.resolved_at) < self.interface_ttl {
                return Ok(current.interface.clone());
            }
        }
        if let Some(failure) = &state.failure {
            if failure.is_fresh(self.failure_ttl, now) {
                return Err(failure.to_error());
            }
        }
        match lookup() {
            Ok(interface) => {
                state.current = Some(CachedInterface {
                    interface: interface.clone(),
                    resolved_at: Instant::now(),
                });
                state.failure = None;
                Ok(interface)
            }
            Err(error) => {
                state.failure = Some(CachedFailure::from_error(&error));
                Err(error)
            }
        }
    }

    /// Resolve one interface address, preserving successful cache entries and coalescing
    /// failed lookups for the failure backoff instead of launching a lookup per flow.
    pub(crate) fn source_address(
        &self,
        interface: &str,
        ipv6: bool,
        lookup: impl FnOnce() -> io::Result<IpAddr>,
    ) -> io::Result<IpAddr> {
        let mut entries = self
            .sources
            .lock()
            .map_err(|_| io::Error::other("direct source cache lock is poisoned"))?;
        let now = Instant::now();
        if let Some(entry) = entries
            .iter()
            .find(|entry| entry.interface == interface && entry.ipv6 == ipv6)
        {
            match &entry.result {
                Ok(address) => return Ok(*address),
                Err(failure) if failure.is_fresh(self.failure_ttl, now) => {
                    return Err(failure.to_error());
                }
                Err(_) => {}
            }
        }
        match lookup() {
            Ok(address) => {
                entries.retain(|entry| !(entry.interface == interface && entry.ipv6 == ipv6));
                entries.push(SourceEntry {
                    interface: interface.to_string(),
                    ipv6,
                    result: Ok(address),
                });
                Ok(address)
            }
            Err(error) => {
                entries.retain(|entry| !(entry.interface == interface && entry.ipv6 == ipv6));
                entries.push(SourceEntry {
                    interface: interface.to_string(),
                    ipv6,
                    result: Err(CachedFailure::from_error(&error)),
                });
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn concurrent_interface_lookups_share_one_call() {
        let cache = Arc::new(DirectEgressLookup::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                cache
                    .interface(|| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(50));
                        Ok("Wi-Fi".to_string())
                    })
                    .expect("interface")
            }));
        }
        for handle in handles {
            assert_eq!(handle.join().expect("thread"), "Wi-Fi");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_interface_lookup_is_cached_until_backoff_expires() {
        let cache = DirectEgressLookup::new(Duration::from_millis(1), Duration::from_millis(40));
        let calls = AtomicUsize::new(0);
        for _ in 0..3 {
            let error = cache
                .interface(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "powershell timed out",
                    ))
                })
                .expect_err("failure");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "powershell timed out");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            cache
                .interface(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok("Wi-Fi".to_string())
                })
                .expect("interface"),
            "Wi-Fi"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn interface_success_is_reused_within_ttl_and_refreshes_after() {
        let cache = DirectEgressLookup::new(Duration::from_millis(20), Duration::from_millis(20));
        let calls = AtomicUsize::new(0);
        for _ in 0..3 {
            assert_eq!(
                cache
                    .interface(|| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok("Wi-Fi".to_string())
                    })
                    .expect("interface"),
                "Wi-Fi"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        thread::sleep(Duration::from_millis(30));
        assert_eq!(
            cache
                .interface(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok("Ethernet".to_string())
                })
                .expect("interface"),
            "Ethernet"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn source_failure_is_cached_and_source_success_stays_cached() {
        let cache = DirectEgressLookup::new(Duration::from_secs(5), Duration::from_millis(20));
        let calls = AtomicUsize::new(0);
        for _ in 0..3 {
            let error = cache
                .source_address("Wi-Fi", true, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "no primary IPv6 address",
                    ))
                })
                .expect_err("missing IPv6");
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        thread::sleep(Duration::from_millis(30));
        let ipv6: IpAddr = "2001:db8::10".parse().expect("IPv6");
        assert_eq!(
            cache
                .source_address("Wi-Fi", true, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(ipv6)
                })
                .expect("IPv6"),
            ipv6
        );
        let ipv4: IpAddr = "192.0.2.10".parse().expect("IPv4");
        assert_eq!(
            cache
                .source_address("Wi-Fi", false, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(ipv4)
                })
                .expect("IPv4"),
            ipv4
        );
        assert_eq!(
            cache
                .source_address("Wi-Fi", false, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok("192.0.2.99".parse().expect("other IPv4"))
                })
                .expect("cached IPv4"),
            ipv4
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
