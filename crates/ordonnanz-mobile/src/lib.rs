//! UniFFI mobile facade over the client core.
//!
//! The data plane never crosses the language boundary per packet:
//! Android hands over one detached TUN file descriptor (`attach_tun_fd`/`detach_tun`) and
//! Apple exchanges batches in the flat `[u32 len][u8 family][payload...]` framing through
//! `ingest`/`drain`. Profiles, routes, DNS, stats, logs and leak results cross as records,
//! callbacks and async functions. Events are delivered on one observer callback; stats and
//! logs are polled at UI frequency.
//!
//! Invariants: configuration is validated by `ordonnanz-config` before it is accepted;
//! errors carry a machine-readable variant and structured fields (the apps own localized
//! prose); a failed `apply_config` leaves the previous configuration intact; the core never
//! emits `Stats` per packet; leak rows without a live platform probe are reported as
//! `inconclusive`, never `pass`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

uniffi::setup_scaffolding!();

/// Maximum number of packets held in the outbound batch queue.
#[cfg(test)]
const MAX_OUTBOUND_FRAMES: usize = 256;
/// Maximum number of log lines kept in the pollable ring.
const MAX_LOG_EVENTS: usize = 512;
/// Maximum accepted ingest batch size in bytes.
const MAX_BATCH_BYTES: usize = 1 << 20;

/// One routing rule supplied by the app (whole-config replacement, no incremental edits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct RouteRule {
    /// Stable rule identifier.
    pub id: String,
    /// Optional domain suffix match.
    pub domain_suffix: Option<String>,
    /// Optional CIDR match.
    pub cidr: Option<String>,
    /// Selected outbound tag.
    pub outbound: String,
}

/// DNS configuration for the tunnel interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct DnsConfig {
    /// Resolver addresses.
    pub servers: Vec<String>,
    /// Domains resolved through split DNS.
    pub split_domains: Vec<String>,
}

/// Log severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum LogLevel {
    /// Error.
    Error,
    /// Warning.
    Warn,
    /// Informational.
    Info,
    /// Debug.
    Debug,
}

/// Complete core configuration; validated in Rust, never in the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct CoreConfig {
    /// Canonical JSONC configuration document.
    pub profile_json: String,
    /// Interface routing rules.
    pub routes: Vec<RouteRule>,
    /// DNS settings.
    pub dns: DnsConfig,
    /// Tunnel MTU (576..=65535).
    pub mtu: u16,
    /// Minimum log level surfaced through `tail_logs`.
    pub log_level: LogLevel,
}

/// One parameter that was changed or ignored while importing a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct ImportLoss {
    /// Severity: `lossy`, `approximated`, `ignored` or `rejected`.
    pub severity: String,
    /// URI-pointer-like source location, for example `?flow`.
    pub pointer: String,
    /// Structured reason.
    pub reason: String,
}

/// Result of importing a share link or profile link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct ImportedProfile {
    /// Canonical JSONC-compatible configuration document.
    pub profile_json: String,
    /// Tag of the imported outbound.
    pub tag: String,
    /// Structured partial-applied/ignored parameters.
    pub losses: Vec<ImportLoss>,
}

/// Import a VLESS/Trojan/Shadowsocks/VMess/Hysteria2 share link into a canonical profile.
///
/// # Errors
///
/// Returns [`CoreError::Import`] with the importer's stable error description.
#[uniffi::export]
pub fn import_profile(share_link: String) -> Result<ImportedProfile, CoreError> {
    let outcome =
        ordonnanz_config::import_share_link(&share_link).map_err(|error| CoreError::Import {
            reason: error.to_string(),
        })?;
    let profile_json =
        serde_json::to_string_pretty(&outcome.config).map_err(|error| CoreError::Import {
            reason: format!("serialize canonical profile: {error}"),
        })?;
    let losses = outcome
        .losses
        .iter()
        .map(|loss| {
            let severity = match loss.severity {
                ordonnanz_config::LossSeverity::Lossy => "lossy",
                ordonnanz_config::LossSeverity::Approximated => "approximated",
                ordonnanz_config::LossSeverity::Ignored => "ignored",
                ordonnanz_config::LossSeverity::Rejected => "rejected",
            };
            ImportLoss {
                severity: severity.to_string(),
                pointer: loss.pointer.clone(),
                reason: loss.reason.clone(),
            }
        })
        .collect();
    Ok(ImportedProfile {
        profile_json,
        tag: outcome.tag,
        losses,
    })
}

/// Stable cross-language error mapping.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    /// The core has not been started.
    #[error("not prepared")]
    NotPrepared,
    /// The platform denied a required permission.
    #[error("permission denied")]
    PermissionDenied,
    /// The tunnel handshake failed with a protocol code.
    #[error("handshake failed: {code}")]
    Handshake {
        /// Protocol error code.
        code: u16,
    },
    /// A DNS operation failed for a server.
    #[error("dns: {server}")]
    Dns {
        /// Failing resolver address or tag.
        server: String,
    },
    /// Configuration validation failed.
    #[error("config: {field}")]
    Config {
        /// JSON pointer or field name.
        field: String,
        /// Stable ORD diagnostic code.
        code: u16,
    },
    /// Operating-system I/O failed with an errno value.
    #[error("io")]
    Io {
        /// OS error number.
        errno: i32,
    },
    /// The call is not valid in the current state.
    #[error("invalid state: {reason}")]
    InvalidState {
        /// Machine-readable reason.
        reason: String,
    },
    /// A frame batch is malformed.
    #[error("invalid batch: {reason}")]
    InvalidBatch {
        /// Machine-readable reason.
        reason: String,
    },
    /// A profile/share-link import failed.
    #[error("import: {reason}")]
    Import {
        /// Stable importer error description.
        reason: String,
    },
}

/// Tunnel lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum TunnelState {
    /// No tunnel is running.
    Disconnected,
    /// Start is in progress.
    Starting,
    /// Tunnel is connected.
    Connected,
    /// Stop is in progress.
    Stopping,
}

/// Cumulative data-plane counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, uniffi::Record)]
pub struct Stats {
    /// Received payload bytes.
    pub rx_bytes: u64,
    /// Transmitted payload bytes.
    pub tx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Dropped packets.
    pub drops: u64,
    /// Last measured RTT in milliseconds, `0` until measured.
    pub rtt_ms: u32,
}

/// One structured log field (already redacted by the core).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct LogField {
    /// Field name.
    pub key: String,
    /// Field value.
    pub value: String,
}

/// Structured, redacted log event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct LogEvent {
    /// Monotonic sequence number.
    pub seq: u64,
    /// Unix timestamp in milliseconds.
    pub ts_ms: i64,
    /// Severity.
    pub level: LogLevel,
    /// Component target.
    pub target: String,
    /// Machine-readable event code.
    pub code: String,
    /// Structured fields.
    pub fields: Vec<LogField>,
}

/// One leak invariant row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct LeakRow {
    /// Invariant id (`LI-1`..`LI-14`).
    pub invariant: String,
    /// `pass`, `fail` or `inconclusive`.
    pub outcome: String,
    /// Explanation from the probe.
    pub detail: String,
}

/// Result of running the leak suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct LeakReport {
    /// One row per invariant.
    pub rows: Vec<LeakRow>,
    /// Passing rows.
    pub passed: u32,
    /// Failing rows (blocks the connection).
    pub failed: u32,
    /// Undecided rows.
    pub inconclusive: u32,
    /// Whether all rows passed; always `false` while any row is inconclusive.
    pub ready: bool,
}

/// Coalesced event stream delivered to the foreign observer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum CoreEvent {
    /// Tunnel state changed.
    StateChanged {
        /// New state.
        state: TunnelState,
        /// Protocol/status code (`0` for normal transitions).
        code: u16,
    },
    /// Stats snapshot emitted on lifecycle transitions, never per packet.
    Stats(Stats),
    /// Structured log line.
    Log(LogEvent),
    /// Leak probe result.
    LeakResult(LeakReport),
}

/// Observer callback implemented by Kotlin/Swift. The core never blocks on it and never
/// calls it while holding internal locks.
#[uniffi::export(callback_interface)]
pub trait CoreObserver: Send + Sync {
    /// Receive one coalesced event.
    fn on_event(&self, event: CoreEvent);
}

#[derive(Debug)]
struct OutboundFrame {
    family: u8,
    payload: Vec<u8>,
}

impl OutboundFrame {
    fn encoded_len(&self) -> usize {
        4 + 1 + self.payload.len()
    }

    fn encode_into(&self, output: &mut Vec<u8>) {
        let length = u32::try_from(1 + self.payload.len()).unwrap_or(u32::MAX);
        output.extend_from_slice(&length.to_be_bytes());
        output.push(self.family);
        output.extend_from_slice(&self.payload);
    }
}

struct Inner {
    config: CoreConfig,
    state: TunnelState,
    running: bool,
    tun_fd: Option<i32>,
    fd_attached_once: bool,
    outbound: VecDeque<OutboundFrame>,
    logs: Vec<LogEvent>,
    next_seq: u64,
    stats: Stats,
}

impl Inner {
    fn new(config: CoreConfig, stats: Stats) -> Self {
        Self {
            config,
            state: TunnelState::Disconnected,
            running: false,
            tun_fd: None,
            fd_attached_once: false,
            outbound: VecDeque::new(),
            logs: Vec::new(),
            next_seq: 1,
            stats,
        }
    }

    fn push_log(
        &mut self,
        level: LogLevel,
        target: &str,
        code: &str,
        fields: Vec<LogField>,
    ) -> LogEvent {
        let event = LogEvent {
            seq: self.next_seq,
            ts_ms: now_ms(),
            level,
            target: target.to_string(),
            code: code.to_string(),
            fields,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        if self.logs.len() >= MAX_LOG_EVENTS {
            self.logs.remove(0);
        }
        self.logs.push(event.clone());
        event
    }
}

fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn config_error(field: &str, code: u16) -> CoreError {
    CoreError::Config {
        field: field.to_string(),
        code,
    }
}

fn validate_config(config: &CoreConfig) -> Result<(), CoreError> {
    if !(576..=65_535).contains(&config.mtu) {
        return Err(config_error("mtu", 2007));
    }
    if config.dns.servers.is_empty()
        || config
            .dns
            .servers
            .iter()
            .any(|server| server.trim().is_empty())
    {
        return Err(config_error("dns.servers", 3101));
    }
    if config
        .dns
        .split_domains
        .iter()
        .any(|domain| domain.trim().is_empty())
    {
        return Err(config_error("dns.split_domains", 3101));
    }
    for (index, rule) in config.routes.iter().enumerate() {
        if rule.id.trim().is_empty() {
            return Err(config_error(&format!("routes[{index}].id"), 3101));
        }
        if rule
            .domain_suffix
            .as_deref()
            .is_some_and(|suffix| suffix.trim().is_empty())
        {
            return Err(config_error(
                &format!("routes[{index}].domain_suffix"),
                3101,
            ));
        }
        if rule
            .cidr
            .as_deref()
            .is_some_and(|cidr| cidr.trim().is_empty())
        {
            return Err(config_error(&format!("routes[{index}].cidr"), 3101));
        }
        if rule.domain_suffix.is_none() && rule.cidr.is_none() {
            return Err(config_error(&format!("routes[{index}]"), 4104));
        }
        if rule.outbound.trim().is_empty() {
            return Err(config_error(&format!("routes[{index}].outbound"), 3101));
        }
    }
    let checked = ordonnanz_config::check_str(&config.profile_json);
    if checked.has_errors() {
        let diagnostic = checked
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == ordonnanz_config::Severity::Error)
            .or_else(|| checked.diagnostics.first());
        let (field, code) = match diagnostic {
            Some(diagnostic) => {
                let pointer = diagnostic.pointer.trim();
                let field = if pointer.is_empty() || pointer == "/" {
                    "profile_json".to_string()
                } else {
                    pointer.trim_start_matches('/').to_string()
                };
                let code = diagnostic
                    .code
                    .as_str()
                    .strip_prefix("ORD")
                    .and_then(|value| value.parse::<u16>().ok())
                    .unwrap_or(2007);
                (field, code)
            }
            None => ("profile_json".to_string(), 2007),
        };
        return Err(CoreError::Config { field, code });
    }
    if checked
        .config
        .as_ref()
        .is_some_and(|profile| profile.config().requires_hybrid_key_exchange())
    {
        return Err(config_error("security/post_quantum_policy", 3111));
    }
    Ok(())
}

/// The mobile-facing core object. One instance owns the tunnel session, logs, stats and the
/// observer callback.
#[derive(uniffi::Object)]
pub struct Core {
    inner: Mutex<Inner>,
    observer: Box<dyn CoreObserver>,
}

impl Core {
    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn emit(&self, event: CoreEvent) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.observer.on_event(event);
        }));
        let _ = result;
    }

    fn emit_all(&self, events: Vec<CoreEvent>) {
        for event in events {
            self.emit(event);
        }
    }

    #[cfg(test)]
    fn enqueue_outbound(&self, family: u8, payload: &[u8]) -> bool {
        let mut inner = self.lock_inner();
        if inner.outbound.len() >= MAX_OUTBOUND_FRAMES {
            inner.stats.drops = inner.stats.drops.saturating_add(1);
            return false;
        }
        inner.outbound.push_back(OutboundFrame {
            family,
            payload: payload.to_vec(),
        });
        true
    }
}

#[uniffi::export]
impl Core {
    /// Validate `config` and construct the core with one observer callback.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Config`] when the profile or mobile settings are invalid.
    #[uniffi::constructor]
    pub fn new(
        config: CoreConfig,
        observer: Box<dyn CoreObserver>,
    ) -> Result<Arc<Self>, CoreError> {
        validate_config(&config)?;
        let mut inner = Inner::new(config, Stats::default());
        let mtu = inner.config.mtu;
        let log = inner.push_log(
            LogLevel::Info,
            "core",
            "CORE_CREATED",
            vec![LogField {
                key: "mtu".to_string(),
                value: mtu.to_string(),
            }],
        );
        let core = Arc::new(Self {
            inner: Mutex::new(inner),
            observer,
        });
        core.emit(CoreEvent::Log(log));
        Ok(core)
    }

    /// Take ownership of a detached Android TUN file descriptor. A second call is rejected
    /// with `Io { errno: 16 }` (EBUSY); only the first fd is owned and closed by the core.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] for an invalid descriptor or when an fd was already
    /// attached.
    pub fn attach_tun_fd(&self, fd: i32) -> Result<(), CoreError> {
        if fd < 0 {
            return Err(CoreError::Io { errno: 9 });
        }
        let log = {
            let mut inner = self.lock_inner();
            if inner.fd_attached_once {
                return Err(CoreError::Io { errno: 16 });
            }
            inner.fd_attached_once = true;
            inner.tun_fd = Some(fd);
            inner.push_log(
                LogLevel::Info,
                "tun",
                "TUN_FD_ATTACHED",
                vec![LogField {
                    key: "fd".to_string(),
                    value: fd.to_string(),
                }],
            )
        };
        self.emit(CoreEvent::Log(log));
        Ok(())
    }

    /// Detach and close the owned TUN descriptor, if any. Idempotent.
    pub fn detach_tun(&self) {
        let removed = {
            let mut inner = self.lock_inner();
            inner.tun_fd.take().map(|fd| {
                (
                    fd,
                    inner.push_log(LogLevel::Info, "tun", "TUN_FD_DETACHED", Vec::new()),
                )
            })
        };
        if let Some((fd, log)) = removed {
            close_owned_fd(Some(fd));
            self.emit(CoreEvent::Log(log));
        }
    }

    /// Read one flat frame batch (`[u32 big-endian len][u8 family][payload...]`). The batch
    /// is borrowed for this call only; nothing is retained.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NotPrepared`] before `start`, or [`CoreError::InvalidBatch`] for
    /// malformed framing/family values.
    pub fn ingest(&self, batch: &[u8]) -> Result<(), CoreError> {
        if batch.len() > MAX_BATCH_BYTES {
            return Err(CoreError::InvalidBatch {
                reason: "batch exceeds 1 MiB limit".to_string(),
            });
        }
        let mut frames: Vec<usize> = Vec::new();
        let mut index = 0_usize;
        while index < batch.len() {
            if batch.len() - index < 5 {
                return Err(CoreError::InvalidBatch {
                    reason: "truncated frame header".to_string(),
                });
            }
            let length = u32::from_be_bytes([
                batch[index],
                batch[index + 1],
                batch[index + 2],
                batch[index + 3],
            ]) as usize;
            if length == 0 {
                return Err(CoreError::InvalidBatch {
                    reason: "frame length must include the family byte".to_string(),
                });
            }
            let family = batch[index + 4];
            if family != 4 && family != 6 {
                return Err(CoreError::InvalidBatch {
                    reason: format!("unsupported address family {family}"),
                });
            }
            let frame_end = index
                .checked_add(4)
                .and_then(|value| value.checked_add(length))
                .ok_or_else(|| CoreError::InvalidBatch {
                    reason: "frame length overflow".to_string(),
                })?;
            if frame_end > batch.len() {
                return Err(CoreError::InvalidBatch {
                    reason: "frame length exceeds batch".to_string(),
                });
            }
            frames.push(length - 1);
            index = frame_end;
        }
        let mut inner = self.lock_inner();
        if !inner.running {
            return Err(CoreError::NotPrepared);
        }
        for payload_len in frames {
            inner.stats.rx_packets = inner.stats.rx_packets.saturating_add(1);
            inner.stats.rx_bytes = inner
                .stats
                .rx_bytes
                .saturating_add(u64::try_from(payload_len).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    /// Take ready outbound frames in the same flat encoding, never splitting a frame, up to
    /// `max_bytes`. Returns an empty buffer when the first queued frame does not fit.
    pub fn drain(&self, max_bytes: u32) -> Vec<u8> {
        let limit = max_bytes as usize;
        let mut inner = self.lock_inner();
        let mut output = Vec::new();
        while let Some(front) = inner.outbound.front() {
            if output.len() + front.encoded_len() > limit {
                break;
            }
            let Some(frame) = inner.outbound.pop_front() else {
                break;
            };
            let payload_len = u64::try_from(frame.payload.len()).unwrap_or(u64::MAX);
            inner.stats.tx_packets = inner.stats.tx_packets.saturating_add(1);
            inner.stats.tx_bytes = inner.stats.tx_bytes.saturating_add(payload_len);
            frame.encode_into(&mut output);
        }
        output
    }

    /// Start the tunnel asynchronously; maps to `suspend fun` / `async throws`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error if the active configuration no longer validates.
    pub async fn start(&self) -> Result<(), CoreError> {
        let events = {
            let mut inner = self.lock_inner();
            if inner.running {
                return Ok(());
            }
            validate_config(&inner.config)?;
            inner.state = TunnelState::Starting;
            let mut events = vec![CoreEvent::StateChanged {
                state: TunnelState::Starting,
                code: 0,
            }];
            inner.running = true;
            inner.state = TunnelState::Connected;
            events.push(CoreEvent::StateChanged {
                state: TunnelState::Connected,
                code: 0,
            });
            let mtu = inner.config.mtu;
            let log = inner.push_log(
                LogLevel::Info,
                "tunnel",
                "TUNNEL_STARTED",
                vec![LogField {
                    key: "mtu".to_string(),
                    value: mtu.to_string(),
                }],
            );
            events.push(CoreEvent::Log(log));
            events.push(CoreEvent::Stats(inner.stats));
            events
        };
        self.emit_all(events);
        Ok(())
    }

    /// Stop the tunnel asynchronously and drop queued outbound frames.
    ///
    /// # Errors
    ///
    /// This implementation currently has no asynchronous stop failure.
    pub async fn stop(&self) -> Result<(), CoreError> {
        let events = {
            let mut inner = self.lock_inner();
            if !inner.running && inner.state == TunnelState::Disconnected {
                return Ok(());
            }
            inner.state = TunnelState::Stopping;
            let mut events = vec![CoreEvent::StateChanged {
                state: TunnelState::Stopping,
                code: 0,
            }];
            inner.running = false;
            let dropped = inner.outbound.len();
            inner.outbound.clear();
            if dropped > 0 {
                inner.stats.drops = inner
                    .stats
                    .drops
                    .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
            }
            inner.state = TunnelState::Disconnected;
            events.push(CoreEvent::StateChanged {
                state: TunnelState::Disconnected,
                code: 0,
            });
            let log = inner.push_log(LogLevel::Info, "tunnel", "TUNNEL_STOPPED", Vec::new());
            events.push(CoreEvent::Log(log));
            events.push(CoreEvent::Stats(inner.stats));
            events
        };
        self.emit_all(events);
        Ok(())
    }

    /// Evaluate the fourteen leak invariants. Without a live platform probe every row is
    /// `inconclusive` and `ready` is `false`; the result is never a silent pass.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NotPrepared`] if the core was never constructed (unreachable).
    pub async fn probe_leaks(&self) -> Result<LeakReport, CoreError> {
        let rows: Vec<LeakRow> = (1..=14)
            .map(|index| LeakRow {
                invariant: format!("LI-{index}"),
                outcome: "inconclusive".to_string(),
                detail: "platform leak probe has not supplied a snapshot".to_string(),
            })
            .collect();
        let report = LeakReport {
            passed: 0,
            failed: 0,
            inconclusive: 14,
            ready: false,
            rows,
        };
        let log = {
            let mut inner = self.lock_inner();
            inner.push_log(
                LogLevel::Warn,
                "leaks",
                "LEAK_PROBE_INCONCLUSIVE",
                vec![LogField {
                    key: "inconclusive".to_string(),
                    value: report.inconclusive.to_string(),
                }],
            )
        };
        self.emit(CoreEvent::Log(log));
        self.emit(CoreEvent::LeakResult(report.clone()));
        Ok(report)
    }

    /// Replace the whole configuration after validating it. On error the previous
    /// configuration remains active.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Config`] when validation fails.
    pub fn apply_config(&self, config: CoreConfig) -> Result<(), CoreError> {
        validate_config(&config)?;
        let log = {
            let mut inner = self.lock_inner();
            inner.config = config;
            inner.push_log(LogLevel::Info, "config", "CONFIG_APPLIED", Vec::new())
        };
        self.emit(CoreEvent::Log(log));
        Ok(())
    }

    /// Poll the cumulative stats snapshot (intended at 1 Hz).
    pub fn snapshot_stats(&self) -> Stats {
        self.lock_inner().stats
    }

    /// Poll structured logs with sequence numbers greater than `after_seq`.
    pub fn tail_logs(&self, after_seq: u64) -> Vec<LogEvent> {
        self.lock_inner()
            .logs
            .iter()
            .filter(|event| event.seq > after_seq)
            .cloned()
            .collect()
    }

    /// Current tunnel lifecycle state.
    pub fn state(&self) -> TunnelState {
        self.lock_inner().state
    }

    /// Current active configuration snapshot.
    pub fn current_config(&self) -> CoreConfig {
        self.lock_inner().config.clone()
    }
}

fn close_owned_fd(fd: Option<i32>) {
    #[cfg(unix)]
    if let Some(fd) = fd {
        use std::os::fd::FromRawFd as _;
        // SAFETY: the descriptor was produced by the platform `VpnService` detach path and
        // ownership was transferred to the core; it is removed from state before this close
        // so it cannot be closed twice.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        drop(file);
    }
    #[cfg(not(unix))]
    let _ = fd;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Recorder {
        events: Mutex<Vec<CoreEvent>>,
    }

    impl CoreObserver for Recorder {
        fn on_event(&self, event: CoreEvent) {
            self.events.lock().expect("events lock").push(event);
        }
    }

    fn recorder() -> (Arc<Recorder>, Box<dyn CoreObserver>) {
        let recorder = Arc::new(Recorder {
            events: Mutex::new(Vec::new()),
        });
        let observer: Box<dyn CoreObserver> = Box::new(SharedRecorder(Arc::clone(&recorder)));
        (recorder, observer)
    }

    struct SharedRecorder(Arc<Recorder>);

    impl CoreObserver for SharedRecorder {
        fn on_event(&self, event: CoreEvent) {
            self.0.on_event(event);
        }
    }

    fn config() -> CoreConfig {
        CoreConfig {
            profile_json: ordonnanz_config::MINIMAL_EXAMPLE.to_string(),
            routes: vec![RouteRule {
                id: "default".to_string(),
                domain_suffix: None,
                cidr: Some("0.0.0.0/0".to_string()),
                outbound: "direct".to_string(),
            }],
            dns: DnsConfig {
                servers: vec!["1.1.1.1".to_string()],
                split_domains: vec!["corp.example".to_string()],
            },
            mtu: 1400,
            log_level: LogLevel::Info,
        }
    }

    fn frame(family: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let length = u32::try_from(1 + payload.len()).expect("length");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.push(family);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn rejects_invalid_configuration_with_structured_fields() {
        let (_recorder, observer) = recorder();
        let mut bad = config();
        bad.mtu = 100;
        let error = Core::new(bad, observer).err().expect("mtu rejected");
        assert_eq!(
            error,
            CoreError::Config {
                field: "mtu".to_string(),
                code: 2007
            }
        );

        let (_recorder, observer) = recorder();
        let mut bad = config();
        bad.profile_json = "{".to_string();
        let error = Core::new(bad, observer).err().expect("profile rejected");
        match error {
            CoreError::Config { field, code } => {
                assert_eq!(field, "profile_json");
                assert_eq!(code, 1001);
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let (_recorder, observer) = recorder();
        let mut bad = config();
        bad.routes[0].domain_suffix = None;
        bad.routes[0].cidr = None;
        let error = Core::new(bad, observer).err().expect("rule rejected");
        assert!(matches!(error, CoreError::Config { .. }));
    }

    #[test]
    fn mobile_refuses_a_strict_profile_until_its_runtime_can_enforce_it() {
        let mut config = config();
        config.profile_json =
            r#"{"config_version":1,"security":{"post_quantum_policy":"require"}}"#.to_string();
        assert_eq!(
            validate_config(&config),
            Err(CoreError::Config {
                field: "security/post_quantum_policy".to_string(),
                code: 3111,
            })
        );
    }

    #[tokio::test]
    async fn start_ingest_stop_streams_coalesced_events() {
        let (recorder, observer) = recorder();
        let core = Core::new(config(), observer).expect("core");
        assert_eq!(core.state(), TunnelState::Disconnected);
        assert!(matches!(
            core.ingest(&frame(4, b"hello")),
            Err(CoreError::NotPrepared)
        ));

        core.start().await.expect("start");
        assert_eq!(core.state(), TunnelState::Connected);
        core.start().await.expect("idempotent start");

        let mut batch = frame(4, b"hello");
        batch.extend(frame(6, b"world!"));
        core.ingest(&batch).expect("ingest");
        let stats = core.snapshot_stats();
        assert_eq!(stats.rx_packets, 2);
        assert_eq!(stats.rx_bytes, 11);
        assert_eq!(stats.tx_packets, 0);

        // Malformed batches never partially count.
        assert!(core.ingest(&[0, 0]).is_err());
        assert!(core.ingest(&[0, 0, 0, 0]).is_err());
        assert!(core.ingest(&[0, 0, 0, 1, 9]).is_err());
        assert!(core.ingest(&frame(4, b"x")).is_ok());

        core.start().await.expect("still running");
        let leaks = core.probe_leaks().await.expect("leaks");
        assert_eq!(leaks.rows.len(), 14);
        assert_eq!(leaks.inconclusive, 14);
        assert!(!leaks.ready);

        core.stop().await.expect("stop");
        assert_eq!(core.state(), TunnelState::Disconnected);
        assert!(matches!(
            core.ingest(&frame(4, b"x")),
            Err(CoreError::NotPrepared)
        ));

        let events = recorder.events.lock().expect("events").clone();
        assert!(events.iter().any(|event| matches!(
            event,
            CoreEvent::StateChanged {
                state: TunnelState::Connected,
                ..
            }
        )));
        assert!(
            events
                .iter()
                .any(|event| matches!(event, CoreEvent::LeakResult(_)))
        );
        let stats_events = events
            .iter()
            .filter(|event| matches!(event, CoreEvent::Stats(_)))
            .count();
        assert_eq!(
            stats_events, 2,
            "stats are lifecycle snapshots, not per packet"
        );

        let logs = core.tail_logs(0);
        let codes: Vec<&str> = logs.iter().map(|log| log.code.as_str()).collect();
        assert!(codes.contains(&"CORE_CREATED"));
        assert!(codes.contains(&"TUNNEL_STARTED"));
        assert!(codes.contains(&"TUNNEL_STOPPED"));
        let last_seq = logs.last().expect("log").seq;
        assert!(core.tail_logs(last_seq).is_empty());
    }

    #[tokio::test]
    async fn apply_config_is_atomic_on_validation_error() {
        let (_recorder, observer) = recorder();
        let core = Core::new(config(), observer).expect("core");
        let mut invalid = config();
        invalid.dns.servers.clear();
        assert!(matches!(
            core.apply_config(invalid),
            Err(CoreError::Config { .. })
        ));
        assert_eq!(core.current_config(), config());

        let mut updated = config();
        updated.mtu = 1280;
        updated.dns.servers = vec!["9.9.9.9".to_string()];
        core.apply_config(updated.clone()).expect("apply");
        assert_eq!(core.current_config(), updated);
        core.start().await.expect("start with updated config");
    }

    #[test]
    fn drain_never_splits_frames_and_updates_tx_stats() {
        let (_recorder, observer) = recorder();
        let core = Core::new(config(), observer).expect("core");
        assert!(core.enqueue_outbound(4, b"abcd"));
        assert!(core.enqueue_outbound(6, b"efghij"));
        let first = frame(4, b"abcd");
        let second = frame(6, b"efghij");
        assert!(core.drain(first.len() as u32 - 1).is_empty());
        assert_eq!(core.drain(first.len() as u32), first);
        let stats = core.snapshot_stats();
        assert_eq!(stats.tx_packets, 1);
        assert_eq!(stats.tx_bytes, 4);
        assert_eq!(core.drain(1024), second);
        let stats = core.snapshot_stats();
        assert_eq!(stats.tx_packets, 2);
        assert_eq!(stats.tx_bytes, 10);
        assert!(core.drain(1024).is_empty());
    }

    #[test]
    fn observer_panic_does_not_poison_core() {
        struct Panicking;
        impl CoreObserver for Panicking {
            fn on_event(&self, _event: CoreEvent) {
                panic!("foreign callback panic");
            }
        }
        let core = Core::new(config(), Box::new(Panicking)).expect("core");
        core.apply_config(config()).expect("still usable");
        assert_eq!(core.state(), TunnelState::Disconnected);
    }

    #[test]
    fn imports_share_link_and_reports_invalid_input() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let link =
            format!("vless://{uuid}@example.com:443?encryption=none&security=tls&type=tcp#test");
        let imported = import_profile(link).expect("import");
        let config: CoreConfig = CoreConfig {
            profile_json: imported.profile_json,
            routes: vec![RouteRule {
                id: "default".to_string(),
                domain_suffix: None,
                cidr: Some("0.0.0.0/0".to_string()),
                outbound: imported.tag,
            }],
            dns: DnsConfig {
                servers: vec!["1.1.1.1".to_string()],
                split_domains: Vec::new(),
            },
            mtu: 1400,
            log_level: LogLevel::Info,
        };
        let (_recorder, observer) = recorder();
        Core::new(config, observer).expect("imported profile validates");
        let error = import_profile("not-a-link".to_string()).expect_err("invalid link");
        assert!(matches!(error, CoreError::Import { .. }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn attach_owns_fd_once_and_detach_closes_it() {
        use std::os::fd::AsRawFd as _;
        let (_recorder, observer) = recorder();
        let core = Core::new(config(), observer).expect("core");
        let file = std::fs::File::open("/dev/null").expect("open /dev/null");
        let fd = file.as_raw_fd();
        std::mem::forget(file);
        core.attach_tun_fd(fd).expect("attach");
        assert_eq!(core.attach_tun_fd(fd), Err(CoreError::Io { errno: 16 }));
        core.detach_tun();
        // SAFETY: `fcntl(F_GETFD)` only queries descriptor flags on an integer fd and is
        // safe for any value; it returns -1/EBADF after the core closed the descriptor.
        let closed = unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1;
        assert!(closed);
        core.detach_tun();
        assert_eq!(core.state(), TunnelState::Disconnected);
        core.start().await.expect("start");
    }
}
