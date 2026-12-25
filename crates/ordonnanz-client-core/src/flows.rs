//! The flow table: one entry per 5-tuple, bounded by capacity.
//!
//! A flow is the unit the engine schedules and accounts for. The table owns the mapping from
//! a 5-tuple to a stable [`FlowId`], so a reload or an accounting record can refer to one
//! flow rather than to a socket.
//!
//! Invariants: the table never exceeds its capacity; eviction is oldest-inserted first; a
//! key that is present always maps to the same id until it is evicted or removed; the
//! eviction queue is compacted so churn cannot grow it without bound.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ordonnanz_core::FlowId;

/// Smoothed variation of successive receive gaps. Long pauses start a new sample.
#[derive(Default)]
pub(crate) struct ArrivalVariation {
    previous_ms: Option<u64>,
    estimate_ms: u64,
}

impl ArrivalVariation {
    pub(crate) const MAX_TOLERANCE_MS: u64 = 80;

    /// Update the estimate, giving the latest difference one quarter of the weight.
    pub(crate) fn observe(&mut self, gap: Duration) {
        if gap >= Duration::from_secs(1) {
            *self = Self::default();
            return;
        }
        let current = gap.as_millis() as u64;
        if let Some(previous) = self.previous_ms.replace(current) {
            self.estimate_ms = (3 * self.estimate_ms + previous.abs_diff(current).min(160)) / 4;
        }
    }

    /// Additional timing tolerance in milliseconds, capped for slow consumers.
    pub(crate) fn tolerance_ms(&self) -> u64 {
        (self.estimate_ms.saturating_sub(4) * 2).min(Self::MAX_TOLERANCE_MS)
    }
}

/// Reply classes are sampled once per batch, including acknowledgments for uploads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyClass {
    Gaming,
    Interactive,
    Playback,
    /// Detected video or audio streaming playback.
    Video,
    /// Detected image or other media responses.
    Media,
    Upload,
    Download,
    Normal,
}

/// User-controlled priority for detected traffic types grouped under Other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficPriority {
    /// Schedule detected bulk downloads ahead of ordinary traffic.
    pub downloads: bool,
    /// Give detected downloads the first turns even above prioritized apps.
    pub downloads_over_apps: bool,
    /// Schedule detected video and audio streams as playback.
    pub video: bool,
    /// Schedule detected image and other media responses ahead of ordinary traffic.
    pub media: bool,
}

impl Default for TrafficPriority {
    fn default() -> Self {
        Self {
            downloads: true,
            downloads_over_apps: false,
            video: true,
            media: true,
        }
    }
}

/// Recent directional load. Decay both directions together to avoid a fixed
/// boundary where a file transfer would briefly lose all its history.
#[derive(Default)]
struct RecentTraffic {
    epoch: Option<Instant>,
    up: u64,
    down: u64,
}

impl RecentTraffic {
    fn add(&mut self, now: Instant, up: u64, down: u64) {
        let epoch = self.epoch.get_or_insert(now);
        let steps = now.saturating_duration_since(*epoch).as_millis() / 125;
        if steps >= 4 {
            *epoch = now;
            self.up = 0;
            self.down = 0;
        } else if steps > 0 {
            *epoch += Duration::from_millis(125 * steps as u64);
            self.up >>= steps;
            self.down >>= steps;
        }
        self.up = self.up.saturating_add(up);
        self.down = self.down.saturating_add(down);
    }

    fn direction(&self, now: Instant) -> ReplyClass {
        let Some(epoch) = self.epoch else {
            return ReplyClass::Normal;
        };
        let steps = now.saturating_duration_since(epoch).as_millis() / 125;
        if steps >= 4 {
            return ReplyClass::Normal;
        }
        let threshold = (16 * 1024u64) << steps;
        if self.up >= threshold && self.up >= self.down.saturating_mul(2) {
            ReplyClass::Upload
        } else if self.down >= threshold && self.down >= self.up.saturating_mul(2) {
            ReplyClass::Download
        } else {
            ReplyClass::Normal
        }
    }
}

/// Per-flow application hint. Snapshot once per poll to preserve FIFO ordering.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum AppFocus {
    /// Keep the ordinary scheduler.
    #[default]
    Standard,
    /// Favor only short bursts of interactive replies.
    Responsive,
    /// Favor the start of playback and recurring segments.
    Media,
}

/// User-defined whole-app route preference reported by socket attribution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppRouteHint {
    /// Keep the configured routing decision.
    #[default]
    Inherit,
    /// Send the flow directly outside the VPN.
    Direct,
    /// Force the flow through the configured VPN outbound.
    Vpn,
}

/// Resolved application route preference and destination overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppRoutePolicy {
    /// Whole-app route preference.
    pub route: AppRouteHint,
    /// Destination (domain suffix or IP) overrides in evaluation order.
    pub rules: Vec<(String, AppRouteHint)>,
}

impl AppRoutePolicy {
    /// Pick the first matching destination rule, then the whole-app choice.
    pub fn hint_for(&self, domain: Option<&str>, ip: std::net::IpAddr) -> AppRouteHint {
        let ip = ip.to_string();
        for (destination, hint) in &self.rules {
            if *hint == AppRouteHint::Inherit {
                continue;
            }
            let destination = destination
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if destination.is_empty() {
                continue;
            }
            if destination == ip {
                return *hint;
            }
            if let Some(domain) = domain {
                let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if domain == destination
                    || domain
                        .strip_suffix(&destination)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                {
                    return *hint;
                }
            }
        }
        self.route
    }
}

/// Shared between the ownership worker and the TUN packet loop.
#[derive(Default, Debug)]
pub struct FocusSignal(std::sync::atomic::AtomicU8);

impl FocusSignal {
    /// Change the hint without changing the route or replacing the connection.
    pub fn set(&self, focus: AppFocus) {
        self.0
            .store(focus as u8, std::sync::atomic::Ordering::Relaxed);
    }

    /// Read the current application hint.
    pub fn get(&self) -> AppFocus {
        match self.0.load(std::sync::atomic::Ordering::Relaxed) {
            n if n == AppFocus::Responsive as u8 => AppFocus::Responsive,
            n if n == AppFocus::Media as u8 => AppFocus::Media,
            _ => AppFocus::Standard,
        }
    }
}

/// Detect short starts and recurring download bursts with bounded scheduling hints.
/// A continuous transfer eventually loses priority even after a qualifying pause.
#[derive(Default)]
pub(crate) struct DownloadPace {
    last: Option<Instant>,
    last_upload: Option<Instant>,
    burst_bytes: u64,
    received: u64,
    uploaded: u64,
    response: crate::traffic::ResponseWindow,
    recent: RecentTraffic,
    download_host: bool,
    media_host: bool,
    recurring: bool,
    variation: Option<ArrivalVariation>,
}

impl DownloadPace {
    /// Enable timing-based adjustments only for sessions that request them.
    pub(crate) fn new(adaptive: bool) -> Self {
        Self {
            variation: adaptive.then(ArrivalVariation::default),
            ..Self::default()
        }
    }

    /// Retain only the label match, never the hostname.
    pub(crate) fn with_domain(mut self, domain: Option<String>) -> Self {
        self.download_host = domain.as_deref().is_some_and(crate::traffic::download_host);
        self.media_host = domain.as_deref().is_some_and(crate::traffic::media_host);
        self
    }

    /// Mark a flow as a recognized download host independently of the scheduling hint.
    pub(crate) fn with_download_host(mut self, download: bool) -> Self {
        self.download_host |= download;
        self
    }

    /// Account for an opening datagram without treating it as a seek.
    pub(crate) fn account_upload(&mut self, now: Instant, bytes: usize) {
        self.recent.add(now, bytes as u64, 0);
        self.uploaded = self.uploaded.saturating_add(bytes as u64);
    }

    /// The absolute response limit cannot reset on subsequent bursts.
    pub(crate) fn response(&mut self, window: crate::traffic::ResponseWindow) {
        // A visible response type outweighs the hostname, even for ordinary HTML.
        if window.explicit_type {
            self.media_host = false;
        }
        self.response = window;
    }

    /// Record newly delivered bytes from one connection using a monotonic clock.
    pub(crate) fn record(&mut self, now: Instant, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if let Some(last) = self.last {
            let gap = now.saturating_duration_since(last);
            let mut segment_gap_ms = 80;
            if let Some(variation) = &mut self.variation {
                // Use the previous estimate so one delayed packet cannot classify itself.
                segment_gap_ms += variation.tolerance_ms();
                variation.observe(gap);
            }
            if gap >= Duration::from_millis(segment_gap_ms) {
                let awaiting_reply = self.recurring && self.burst_bytes == 0;
                self.recurring = gap < Duration::from_secs(15)
                    && (self.burst_bytes >= 32 * 1024 || awaiting_reply);
                self.burst_bytes = 0;
            }
        }
        self.burst_bytes = self.burst_bytes.saturating_add(bytes);
        self.received = self.received.saturating_add(bytes);
        self.recent.add(now, 0, bytes);
        self.last = Some(now);
    }

    /// A compact request can start a new segment before the previous download pauses.
    /// Exclude tiny control messages and sustained uploads from this signal.
    pub(crate) fn request(&mut self, now: Instant, bytes: usize) {
        self.account_upload(now, bytes);
        if bytes < 64 {
            return;
        }
        let previous = self.last_upload.replace(now);
        if bytes > 2048
            || self.burst_priority()
            || previous.is_some_and(|last| {
                now.saturating_duration_since(last) < Duration::from_millis(250)
            })
            || !self
                .last
                .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(15))
        {
            return;
        }
        self.burst_bytes = 0;
        self.recurring = true;
    }

    fn domain_priority(&self) -> bool {
        self.media_host
            && self.received <= 256 * 1024
            && self.received >= self.uploaded.saturating_mul(8)
    }

    /// Give new requests a short head start and resumed segments a longer one.
    pub(crate) fn prefers_low_latency(&self) -> bool {
        self.burst_priority()
            || self.received <= u64::from(self.response.end)
            || self.domain_priority()
    }

    /// A direction change can supersede an earlier file response on the same connection.
    pub(crate) fn reply_class(&self, now: Instant) -> ReplyClass {
        let direction = self.recent.direction(now);
        if direction == ReplyClass::Upload {
            return direction;
        }
        if self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_millis(500))
        {
            return ReplyClass::Normal;
        }
        if !self.prefers_low_latency() {
            return direction;
        }
        let response = self.received <= u64::from(self.response.end);
        if response && self.response.media {
            return ReplyClass::Media;
        }
        if response && !self.response.streaming {
            return ReplyClass::Download;
        }
        if (response && self.response.video)
            || (self.recurring && self.burst_priority())
            || (!self.download_host && self.domain_priority())
        {
            return ReplyClass::Video;
        }
        // Keep small interactive replies in the protected queue, out of a long file FIFO.
        if self.burst_bytes < 16 * 1024 && direction == ReplyClass::Normal {
            ReplyClass::Normal
        } else {
            ReplyClass::Download
        }
    }

    pub(crate) fn focused_reply(&self, now: Instant, focus: AppFocus) -> ReplyClass {
        let normal = self.reply_class(now);
        if focus == AppFocus::Standard
            || self.download_host
            || self.response.explicit_type
            || self.last.is_none_or(|last| {
                now.saturating_duration_since(last) >= Duration::from_millis(500)
            })
        {
            return normal;
        }
        match focus {
            AppFocus::Responsive
                if normal == ReplyClass::Normal
                    && self.burst_bytes < 16 * 1024
                    && self.recent.up > 0
                    && self.recent.down < 16 * 1024 =>
            {
                ReplyClass::Interactive
            }
            AppFocus::Media if normal != ReplyClass::Upload && self.burst_priority() => {
                ReplyClass::Playback
            }
            _ => normal,
        }
    }

    fn burst_priority(&self) -> bool {
        let allowance = if self.recurring {
            2 * 1024 * 1024
        } else {
            64 * 1024
        };
        self.burst_bytes <= allowance
    }
}

#[test]
fn optimizer_yields_to_bulk_and_preserves_idle_behavior() {
    let mut pace = DownloadPace::default();
    let now = Instant::now();
    pace.account_upload(now, 64);
    pace.record(now, 200);
    assert_eq!(
        pace.focused_reply(now, AppFocus::Responsive),
        ReplyClass::Interactive
    );
    assert_eq!(
        pace.focused_reply(now, AppFocus::Media),
        ReplyClass::Playback
    );
    assert_eq!(
        pace.focused_reply(now + Duration::from_secs(2), AppFocus::Responsive),
        ReplyClass::Normal
    );
    pace.record(now, 128 * 1024);
    for hint in [AppFocus::Responsive, AppFocus::Media, AppFocus::Standard] {
        assert_eq!(pace.focused_reply(now, hint), ReplyClass::Download);
    }
}

/// Transport a flow uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// A stream flow.
    Tcp,
    /// A datagram flow.
    Udp,
}

/// The five values that identify a flow. The inbound is implied by the table's owner.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Stream or datagram.
    pub transport: Transport,
    /// Where the packet came from.
    pub source: SocketAddr,
    /// Where it is going.
    pub destination: SocketAddr,
}

impl FlowKey {
    /// Build a key.
    pub fn new(transport: Transport, source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            transport,
            source,
            destination,
        }
    }
}

/// What the table knows about one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    /// Stable identifier.
    pub id: FlowId,
    /// The five-tuple.
    pub key: FlowKey,
}

#[derive(Debug)]
struct Entry {
    id: FlowId,
    key: FlowKey,
}

/// A bounded map from five-tuple to flow id.
#[derive(Debug)]
pub struct FlowTable {
    capacity: usize,
    entries: HashMap<FlowKey, Entry>,
    order: VecDeque<FlowKey>,
    next_id: u64,
}

impl FlowTable {
    /// Build a table. A capacity of zero is treated as one, because a data plane with no
    /// flows is not a useful configuration.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_id: 0,
        }
    }

    /// Number of live flows.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The configured capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of keys waiting in the eviction queue, for tests that prove compaction.
    pub fn queued(&self) -> usize {
        self.order.len()
    }

    /// Look a flow up, inserting it and evicting the oldest when the table is full.
    pub fn get_or_insert(&mut self, key: FlowKey) -> Flow {
        if let Some(entry) = self.entries.get(&key) {
            return Flow {
                id: entry.id,
                key: entry.key.clone(),
            };
        }

        while self.entries.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }

        let id = FlowId::from_raw(self.next_id);
        self.next_id += 1;
        self.entries.insert(
            key.clone(),
            Entry {
                id,
                key: key.clone(),
            },
        );
        self.order.push_back(key.clone());
        self.compact();

        Flow { id, key }
    }

    /// Remove a flow, returning the id it had.
    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowId> {
        self.entries.remove(key).map(|entry| entry.id)
    }

    /// Look up without inserting.
    pub fn get(&self, key: &FlowKey) -> Option<FlowId> {
        self.entries.get(key).map(|entry| entry.id)
    }

    /// Stale keys are left in the queue by removal; rebuild it when it is twice capacity.
    fn compact(&mut self) {
        if self.order.len() <= self.capacity * 2 {
            return;
        }
        self.order.retain(|key| self.entries.contains_key(key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steam_content_hosts_are_downloads_not_playback() {
        let now = Instant::now();
        let mut pace = DownloadPace::default().with_domain(Some("cache1.steamcontent.com".into()));
        pace.record(now, 128 * 1024);
        assert_eq!(pace.reply_class(now), ReplyClass::Download);
        assert_eq!(
            pace.focused_reply(now, AppFocus::Media),
            ReplyClass::Download
        );
        let mut hidden = DownloadPace::default().with_download_host(true);
        hidden.record(now, 128 * 1024);
        assert_eq!(
            hidden.focused_reply(now, AppFocus::Responsive),
            ReplyClass::Download
        );
    }

    #[test]
    fn app_route_policy_prefers_matching_destination_rules() {
        let policy = AppRoutePolicy {
            route: AppRouteHint::Vpn,
            rules: vec![
                ("direct.example".into(), AppRouteHint::Direct),
                ("203.0.113.9".into(), AppRouteHint::Direct),
            ],
        };
        let ip = "203.0.113.10".parse().unwrap();
        assert_eq!(
            policy.hint_for(Some("api.direct.example"), ip),
            AppRouteHint::Direct
        );
        assert_eq!(
            policy.hint_for(Some("direct.example"), ip),
            AppRouteHint::Direct
        );
        assert_eq!(
            policy.hint_for(Some("other.example"), ip),
            AppRouteHint::Vpn
        );
        assert_eq!(
            policy.hint_for(None, "203.0.113.9".parse().unwrap()),
            AppRouteHint::Direct
        );
        assert_eq!(
            AppRoutePolicy::default().hint_for(Some("example"), ip),
            AppRouteHint::Inherit
        );
    }

    #[test]
    fn direction_follows_recent_transfers_and_expires() {
        let start = Instant::now();
        let mut pace = DownloadPace::default();
        pace.request(start, 1024);
        assert_eq!(pace.reply_class(start), ReplyClass::Normal);
        pace.request(start, 128 * 1024);
        assert_eq!(pace.reply_class(start), ReplyClass::Upload);
        let later = start + Duration::from_millis(250);
        pace.record(later, 96 * 1024);
        assert_eq!(pace.reply_class(later), ReplyClass::Download);
        pace.request(later, 256 * 1024);
        assert_eq!(pace.reply_class(later), ReplyClass::Upload);
        assert_eq!(
            pace.reply_class(later + Duration::from_millis(500)),
            ReplyClass::Normal
        );
        let next = later + Duration::from_secs(20);
        pace.record(next, 1024);
        assert_eq!(pace.reply_class(next), ReplyClass::Normal);
        pace.record(next, 128 * 1024);
        assert_eq!(pace.reply_class(next), ReplyClass::Download);
        pace.request(next, 128 * 1024);
        assert_eq!(pace.reply_class(next), ReplyClass::Normal);
    }

    #[test]
    fn explicit_text_response_cancels_the_weak_media_hint() {
        let now = Instant::now();
        let mut pace = DownloadPace::default().with_domain(Some("video.example".into()));
        let mut hint = crate::traffic::ResponseHint::default();
        for part in [
            b"HTTP/1.1 200 OK\r\nContent-Ty".as_slice(),
            b"pe: text/html\r\n\r\n",
        ] {
            let limit = hint.feed(part);
            let decision = hint.window(limit);
            if decision.explicit_type {
                pace.response(decision);
            }
        }
        pace.record(now, 1024);
        assert_eq!(pace.reply_class(now), ReplyClass::Normal);
        pace.record(now, 128 * 1024);
        assert_eq!(pace.reply_class(now), ReplyClass::Download);
    }

    #[test]
    fn attachment_and_download_hosts_do_not_claim_playback() {
        let now = Instant::now();
        for (domain, fields, class) in [
            (
                "media.example",
                "Content-Type: video/mp4",
                ReplyClass::Video,
            ),
            (
                "media.example",
                "Content-Type: video/mp4\r\nContent-Disposition: attachment",
                ReplyClass::Download,
            ),
            (
                "media.example",
                "Content-Type: audio/webm",
                ReplyClass::Media,
            ),
            (
                "media.example",
                "Content-Type: image/webp",
                ReplyClass::Media,
            ),
            ("download.example", "", ReplyClass::Download),
            ("video.example", "", ReplyClass::Video),
        ] {
            let mut pace = DownloadPace::default().with_domain(Some(domain.into()));
            let mut hint = crate::traffic::ResponseHint::default();
            let header = format!("HTTP/1.1 200 OK\r\n{fields}\r\n\r\n");
            let limit = hint.feed(header.as_bytes());
            pace.response(hint.window(limit));
            pace.record(now, 128 * 1024);
            assert_eq!(pace.reply_class(now), class);
        }
    }

    #[test]
    fn jitter_does_not_turn_every_irregular_gap_into_a_new_segment() {
        let mut fixed = DownloadPace::new(false);
        let mut adaptive = DownloadPace::new(true);
        let mut now = Instant::now();
        for gap in [0, 1, 60, 1, 60, 1, 90] {
            now += Duration::from_millis(gap);
            fixed.record(now, 512 * 1024);
            adaptive.record(now, 512 * 1024);
        }
        assert!(fixed.prefers_low_latency());
        assert!(!adaptive.prefers_low_latency());
        adaptive.record(now + Duration::from_millis(200), 128 * 1024);
        assert!(adaptive.prefers_low_latency());
    }

    #[test]
    fn seek_during_download_has_a_bounded_window_and_filters_control_traffic() {
        let mut pace = DownloadPace::default();
        let now = Instant::now();
        pace.record(now, 3 * 1024 * 1024);
        pace.request(now, 40);
        assert!(!pace.prefers_low_latency());
        pace.request(now, 512);
        pace.record(now, 96 * 1024);
        assert!(pace.prefers_low_latency());
        pace.record(now, 2 * 1024 * 1024);
        pace.request(now, 512);
        assert!(!pace.prefers_low_latency());
        let later = now + Duration::from_millis(300);
        pace.request(later, 8192);
        pace.request(later, 512);
        assert!(!pace.prefers_low_latency());
        pace.request(later + Duration::from_secs(1), 512);
        pace.record(later + Duration::from_secs(2), 128 * 1024);
        assert!(pace.prefers_low_latency());
    }

    fn key(port: u16) -> FlowKey {
        FlowKey::new(
            Transport::Tcp,
            format!("10.0.0.2:{port}").parse().expect("fixture address"),
            "198.51.100.1:443".parse().expect("fixture address"),
        )
    }

    #[test]
    fn a_key_maps_to_one_stable_id() {
        let mut table = FlowTable::new(16);
        let first = table.get_or_insert(key(1000));
        let second = table.get_or_insert(key(1000));
        assert_eq!(first.id, second.id);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn the_table_never_exceeds_its_capacity() {
        let mut table = FlowTable::new(100);
        for port in 0..10_000_u16 {
            table.get_or_insert(key(port));
            assert!(table.len() <= 100);
        }
        assert_eq!(table.len(), 100);
        assert_eq!(table.queued(), 100);
    }

    #[test]
    fn eviction_removes_the_oldest_flow_first() {
        let mut table = FlowTable::new(2);
        table.get_or_insert(key(1));
        table.get_or_insert(key(2));
        table.get_or_insert(key(3));

        assert!(table.get(&key(1)).is_none());
        assert!(table.get(&key(2)).is_some());
        assert!(table.get(&key(3)).is_some());
    }

    #[test]
    fn removal_frees_a_slot_and_is_idempotent() {
        let mut table = FlowTable::new(2);
        let flow = table.get_or_insert(key(1));
        assert_eq!(table.remove(&key(1)), Some(flow.id));
        assert_eq!(table.remove(&key(1)), None);
        assert!(table.is_empty());
    }

    #[test]
    fn the_queue_is_compacted_under_churn() {
        let mut table = FlowTable::new(10);
        for port in 0..1_000_u16 {
            table.get_or_insert(key(port));
            table.remove(&key(port));
        }
        assert!(table.queued() <= 20, "queue grew to {}", table.queued());
        assert!(table.is_empty());
    }

    #[test]
    fn ids_are_never_reused_across_eviction() {
        let mut table = FlowTable::new(1);
        let first = table.get_or_insert(key(1));
        let second = table.get_or_insert(key(2));
        assert_ne!(first.id, second.id);
    }

    #[test]
    fn a_zero_capacity_table_still_holds_one_flow() {
        let mut table = FlowTable::new(0);
        assert_eq!(table.capacity(), 1);
        table.get_or_insert(key(1));
        assert_eq!(table.len(), 1);
    }
}
