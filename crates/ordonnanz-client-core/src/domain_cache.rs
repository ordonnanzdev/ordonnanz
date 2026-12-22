//! Session-local DNS observations. Scheduling requires one recent, unambiguous
//! name. Routing keeps its independent last-name policy.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ROUTE_TTL: Duration = Duration::from_secs(600);
/// TTL advertised by the local resolver for successful address answers.
pub const ANSWER_TTL_SECS: u32 = 60;
const HINT_TTL: Duration = Duration::from_secs(ANSWER_TTL_SECS as u64);
const CAPACITY: usize = 4096;

struct Entry {
    domain: String,
    seen: Instant,
    stale: bool,
    conflict_until: Option<Instant>,
}

/// Bounded address-to-name map owned by one tunnel session.
#[derive(Default)]
pub struct DomainCache {
    entries: Mutex<HashMap<IpAddr, Entry>>,
}

impl std::fmt::Debug for DomainCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainCache").finish_non_exhaustive()
    }
}

impl DomainCache {
    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Observe addresses returned by the session resolver, without issuing any lookups.
    pub fn record(&self, domain: &str, answers: &[IpAddr]) {
        self.record_at(domain, answers, false, Instant::now());
    }

    /// Keep stale fallback answers available to routing without giving them priority.
    pub fn record_resolution(&self, domain: &str, resolution: &ordonnanz_dns::Resolution) {
        self.record_at(
            domain,
            &resolution.answers,
            resolution.source == ordonnanz_dns::AnswerSource::CachedStale,
            Instant::now(),
        );
    }

    fn record_at(&self, domain: &str, answers: &[IpAddr], stale: bool, now: Instant) {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || answers.is_empty() {
            return;
        }
        let mut entries = self.lock();
        for &ip in answers.iter().take(CAPACITY) {
            if let Some(entry) = entries.get_mut(&ip) {
                if entry.domain != domain {
                    entry.conflict_until = Some(entry.seen + HINT_TTL);
                    entry.domain.clone_from(&domain);
                }
                entry.stale = stale;
                entry.seen = now;
                continue;
            }
            if entries.len() >= CAPACITY {
                // Reclaim in batches to avoid a full scan for every new answer.
                entries.retain(|_, entry| now.saturating_duration_since(entry.seen) < ROUTE_TTL);
                if entries.len() >= CAPACITY {
                    let mut oldest: Vec<_> = entries.iter().map(|(&ip, e)| (e.seen, ip)).collect();
                    let (evict, _, _) = oldest.select_nth_unstable(CAPACITY / 8);
                    for (_, addr) in evict {
                        entries.remove(addr);
                    }
                }
            }
            entries.insert(
                ip,
                Entry {
                    domain: domain.clone(),
                    seen: now,
                    stale,
                    conflict_until: None,
                },
            );
        }
    }

    /// Most recent name for the existing route policy, independent of traffic class.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.lookup_at(ip, Instant::now(), false)
    }

    /// Ignore stale or shared addresses when assigning a new TCP or UDP flow priority.
    pub fn scheduling_hint(&self, ip: IpAddr) -> Option<String> {
        self.lookup_at(ip, Instant::now(), true)
    }

    fn lookup_at(&self, ip: IpAddr, now: Instant, scheduling: bool) -> Option<String> {
        let mut entries = self.lock();
        let entry = entries.get(&ip)?;
        let age = now.saturating_duration_since(entry.seen);
        if age >= ROUTE_TTL {
            entries.remove(&ip);
            return None;
        }
        if scheduling
            && (entry.stale
                || age >= HINT_TTL
                || entry.conflict_until.is_some_and(|until| now < until))
        {
            return None;
        }
        Some(entry.domain.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_answers_do_not_refresh_priority() {
        let cache = DomainCache::default();
        let ip = "192.0.2.3".parse().unwrap();
        let mut answer = ordonnanz_dns::Resolution {
            answers: vec![ip],
            source: ordonnanz_dns::AnswerSource::Cache,
            server: None,
        };
        cache.record_resolution("video.example", &answer);
        assert!(cache.scheduling_hint(ip).is_some());
        answer.source = ordonnanz_dns::AnswerSource::CachedStale;
        cache.record_resolution("video.example", &answer);
        assert_eq!(cache.lookup(ip).as_deref(), Some("video.example"));
        assert!(cache.scheduling_hint(ip).is_none());
        answer.source = ordonnanz_dns::AnswerSource::Upstream;
        cache.record_resolution("video.example", &answer);
        assert!(cache.scheduling_hint(ip).is_some());
    }

    #[test]
    fn domain_cache_expires_and_bounds_entries() {
        let cache = DomainCache::default();
        let start = Instant::now();
        let answers: Vec<IpAddr> = (0..CAPACITY + 10)
            .map(|id| IpAddr::from((id as u32).to_be_bytes()))
            .collect();
        cache.record_at("Example.COM.", &answers, false, start);
        assert_eq!(cache.lock().len(), CAPACITY);
        cache.record_at(
            "other.example",
            &answers[CAPACITY..],
            false,
            start + HINT_TTL,
        );
        assert!(cache.lock().len() <= CAPACITY);
        assert_eq!(
            cache
                .lookup_at(answers[CAPACITY], start + HINT_TTL, true)
                .as_deref(),
            Some("other.example")
        );
        assert!(
            cache
                .lookup_at(answers[CAPACITY], start + HINT_TTL + ROUTE_TTL, false)
                .is_none()
        );
    }

    #[test]
    fn conflicting_names_suppress_hints_until_the_other_answer_expires() {
        let cache = DomainCache::default();
        let start = Instant::now();
        let ips = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        cache.record_at("Media.Example.", &ips, false, start);
        cache.record_at("media.example", &ips, false, start);
        for ip in ips {
            assert_eq!(
                cache.lookup_at(ip, start, true).as_deref(),
                Some("media.example")
            );
        }
        cache.record_at(
            "download.example",
            &ips,
            false,
            start + Duration::from_secs(5),
        );
        cache.record_at(
            "download.example",
            &ips,
            false,
            start + Duration::from_secs(8),
        );
        for ip in ips {
            assert!(
                cache
                    .lookup_at(ip, start + Duration::from_secs(59), true)
                    .is_none()
            );
            assert_eq!(
                cache.lookup_at(ip, start + HINT_TTL, true).as_deref(),
                Some("download.example")
            );
            let later = start + Duration::from_secs(68);
            assert!(cache.lookup_at(ip, later, true).is_none());
            assert_eq!(
                cache.lookup_at(ip, later, false).as_deref(),
                Some("download.example")
            );
        }
    }
}
