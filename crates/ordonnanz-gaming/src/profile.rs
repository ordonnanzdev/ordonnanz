//! G-01 game profile schema: JSONC parsing, typed settings and validation.
//!
//! The schema mirrors document 69 (Gaming mode): per-game matchers, endpoint sources,
//! path candidates, measurement window, QoS/MTU, background pause policy, schedule and
//! selection/claims policy. Comments and trailing commas are accepted on disk and the
//! validated document is strict JSON-compatible data.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Why a gaming profile failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// JSONC syntax or JSON shape is wrong.
    #[error("invalid gaming profile: {0}")]
    Parse(String),
    /// A field is outside the documented range or conflicts with policy.
    #[error("invalid gaming setting: {0}")]
    Invalid(String),
}

/// Operating mode of the gaming layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameMode {
    /// One toggle with automatic profile choices.
    Auto,
    /// Every expert knob is exposed.
    Expert,
}

/// Probe protocol used by the measurement suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeProtocol {
    /// ICMP echo fallback.
    Icmp,
    /// UDP probe fallback.
    Udp,
    /// TCP probe fallback.
    Tcp,
    /// Passive observation where available.
    Passive,
}

/// Jitter statistic kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JitterKind {
    /// RFC 3550 interarrival jitter.
    #[serde(rename = "rfc3550")]
    Rfc3550,
}

/// DSCP codepoint for game flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dscp {
    /// Expedited Forwarding (46).
    Ef,
    /// Assured Forwarding 41 (34).
    Af41,
    /// Class Selector 4 (32).
    Cs4,
    /// No marking.
    None,
}

impl Dscp {
    /// Numeric DSCP value.
    pub const fn value(self) -> u8 {
        match self {
            Self::Ef => 46,
            Self::Af41 => 34,
            Self::Cs4 => 32,
            Self::None => 0,
        }
    }

    /// Wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ef => "ef",
            Self::Af41 => "af41",
            Self::Cs4 => "cs4",
            Self::None => "none",
        }
    }
}

/// Where game-flow marking is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MarkScope {
    /// Physical/WAN egress.
    Wan,
    /// Tunnel/LAN egress.
    Lan,
    /// Both scopes.
    Both,
}

/// Queue discipline advice for the host/CPE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueueKind {
    /// Linux fq_codel.
    #[serde(rename = "fq_codel")]
    FqCodel,
    /// CAKE.
    Cake,
    /// No queue management.
    None,
}

/// MTU discovery mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MtuMode {
    /// Path MTU discovery.
    Pmtud,
    /// Fixed MTU from probe sizes.
    Fixed,
    /// Disabled.
    Off,
}

/// Background pause target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseTarget {
    /// Operating-system automatic updates.
    OsUpdate,
    /// Launcher/application downloads.
    Launcher,
    /// Delivery Optimization/BITS/background updater throttling.
    Updater,
}

/// Weekday for schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

/// One per-game profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameProfile {
    /// Stable game id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Flow match rules.
    #[serde(rename = "match")]
    pub match_rule: MatchRule,
    /// Endpoint discovery sources.
    pub endpoint_sources: EndpointSources,
    /// Candidate path selection policy.
    pub paths: PathsConfig,
    /// Measurement window.
    pub measure: MeasureConfig,
    /// QoS/marking policy.
    pub qos: QosConfig,
    /// MTU policy.
    pub mtu: MtuConfig,
    /// Background pause policy.
    pub pause: PauseConfig,
    /// Optional per-game schedule.
    #[serde(default)]
    pub schedule: Vec<ScheduleSlot>,
}

/// Flow classification for a title.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchRule {
    /// Process names (unioned across platforms).
    #[serde(default)]
    pub process: Vec<String>,
    /// Steam application id.
    #[serde(default)]
    pub steam_appid: Option<u64>,
    /// Destination ports.
    #[serde(default)]
    pub dst_port: Vec<u16>,
    /// Rule-set tags.
    #[serde(default)]
    pub rule_set: Vec<String>,
    /// Publisher ASN numbers.
    #[serde(default)]
    pub asn: Vec<u32>,
}

/// One endpoint source entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    /// Whether the source is enabled.
    pub enabled: bool,
    /// Optional record TTL.
    #[serde(default)]
    pub ttl: Option<String>,
    /// Optional remote URL.
    #[serde(default)]
    pub url: Option<String>,
    /// Optional refresh interval.
    #[serde(default)]
    pub refresh: Option<String>,
    /// Optional use mode (for example `label_only`).
    #[serde(default, rename = "use")]
    pub usage: Option<String>,
    /// Optional source provider.
    #[serde(default)]
    pub source: Option<String>,
}

/// Endpoint discovery sources for a game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSources {
    /// Client-observed sockets (the per-match truth).
    pub client_observed: SourceConfig,
    /// Publisher region/relay lists.
    #[serde(default)]
    pub publisher_list: Option<SourceConfig>,
    /// DNS answer labels.
    #[serde(default)]
    pub dns: Option<SourceConfig>,
    /// Publisher ASN prefix lists.
    #[serde(default)]
    pub asn_prefixes: Option<SourceConfig>,
}

/// Candidate paths and split/pin policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsConfig {
    /// Candidate list (`direct`, `exit:*`, `relay:*`).
    pub candidates: Vec<String>,
    /// Allow split: game flows via relay, rest normal.
    pub allow_split: bool,
    /// Freeze selection while a match is live.
    pub pin_during_session: bool,
    /// Penalty per hop in milliseconds.
    pub hop_penalty_ms: f64,
}

/// Probe configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    /// Probe protocol.
    pub protocol: ProbeProtocol,
    /// Maximum TTL for per-hop probes.
    pub ttl_max: u8,
    /// Probe rate per second.
    pub rate_pps: u32,
}

/// Loaded-condition phase configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadedConfig {
    /// Whether loaded measurements run.
    pub enabled: bool,
    /// Uplink saturation percentage.
    pub saturate_pct: u8,
    /// Burst duration in seconds.
    pub duration_s: u32,
}

/// Measurement window configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasureConfig {
    /// Window duration in seconds.
    pub window_s: u32,
    /// Number of interleaved blocks.
    pub blocks: u32,
    /// Probe settings.
    pub probe: ProbeConfig,
    /// Loaded phase settings.
    pub loaded: LoadedConfig,
    /// Jitter definition.
    pub jitter: JitterKind,
    /// Minimum samples before a verdict.
    pub min_samples: u32,
}

/// QoS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosConfig {
    /// DSCP codepoint.
    pub dscp: Dscp,
    /// Marking scope.
    pub mark_scope: MarkScope,
    /// Queue discipline.
    pub queue: QueueKind,
}

/// MTU configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MtuConfig {
    /// Discovery mode.
    pub mode: MtuMode,
    /// Candidate sizes.
    pub probe_sizes: Vec<u16>,
    /// Cache duration.
    pub cache: String,
}

/// Background pause policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseConfig {
    /// Targets eligible for pausing.
    pub targets: Vec<PauseTarget>,
    /// Maximum window in minutes.
    pub max_minutes: u32,
    /// Restore automatically at expiry.
    pub auto_restore: bool,
    /// Security updates stay enabled.
    pub security_exempt: bool,
}

/// One schedule slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleSlot {
    /// Active weekdays.
    pub days: Vec<Weekday>,
    /// Start time `HH:MM`.
    pub from: String,
    /// End time `HH:MM` (24:00 allowed).
    pub to: String,
}

/// Selection weights.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Weights {
    /// Median RTT weight.
    pub median: f64,
    /// p95 RTT weight.
    pub p95: f64,
    /// Loss weight.
    pub loss: f64,
    /// Jitter weight.
    pub jitter: f64,
}

/// Hysteresis thresholds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteresis {
    /// Minimum median gain in milliseconds.
    pub min_gain_ms: f64,
    /// Minimum relative median gain percentage.
    pub min_gain_pct: f64,
    /// Consecutive winning windows required.
    pub windows: u32,
    /// Cooldown in minutes after a switch.
    pub cooldown_min: u32,
    /// Maximum switches per hour.
    pub max_switches_per_hour: u32,
}

/// Disqualification rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disqualify {
    /// Loss percentage threshold.
    pub loss_pct: f64,
    /// Disqualify a path with an MTU black hole.
    pub mtu_blackhole: bool,
    /// Disqualify NAT type regressions.
    pub nat_type_regression: bool,
}

/// Selection policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionProfile {
    /// Score weights.
    pub weights: Weights,
    /// Hysteresis settings.
    pub hysteresis: Hysteresis,
    /// Disqualification rules.
    pub disqualify: Disqualify,
}

/// Claim/evidence policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsProfile {
    /// Require a control window for claims.
    pub require_control_window: bool,
    /// Maximum control drift as a fraction of the claim.
    pub control_drift_ratio: f64,
}

/// Top-level gaming document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GamingProfile {
    /// Master Game Mode switch.
    pub enabled: bool,
    /// Auto or expert mode.
    pub mode: GameMode,
    /// Per-game profiles.
    pub games: Vec<GameProfile>,
    /// Path selection policy.
    pub selection: SelectionProfile,
    /// Evidence/claim policy.
    pub claims: ClaimsProfile,
}

fn valid_clock(value: &str, allow_24: bool) -> bool {
    let Some((hour, minute)) = value.split_once(':') else {
        return false;
    };
    if hour.len() != 2 || minute.len() != 2 {
        return false;
    }
    let Ok(hour) = hour.parse::<u32>() else {
        return false;
    };
    let Ok(minute) = minute.parse::<u32>() else {
        return false;
    };
    if allow_24 && hour == 24 {
        return minute == 0;
    }
    hour < 24 && minute < 60
}

fn valid_duration(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(unit) = chars.next_back() else {
        return false;
    };
    if !matches!(unit, 's' | 'm' | 'h' | 'd') {
        return false;
    }
    let number: String = chars.collect();
    !number.is_empty() && number.chars().all(|character| character.is_ascii_digit())
}

impl GamingProfile {
    /// Validate every range, identifier and policy rule.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] naming the first violated setting.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.enabled && self.games.is_empty() {
            return Err(ProfileError::Invalid(
                "enabled gaming profile needs at least one game".to_string(),
            ));
        }
        let mut ids = BTreeSet::new();
        for game in &self.games {
            if game.id.is_empty() || !ids.insert(game.id.as_str()) {
                return Err(ProfileError::Invalid(format!(
                    "game id `{}` is empty or duplicated",
                    game.id
                )));
            }
            if game.name.trim().is_empty() {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has an empty name",
                    game.id
                )));
            }
            if game.match_rule.process.is_empty()
                && game.match_rule.steam_appid.is_none()
                && game.match_rule.dst_port.is_empty()
                && game.match_rule.rule_set.is_empty()
                && game.match_rule.asn.is_empty()
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has no match selector",
                    game.id
                )));
            }
            if game
                .match_rule
                .process
                .iter()
                .any(|name| name.trim().is_empty())
                || game
                    .match_rule
                    .rule_set
                    .iter()
                    .any(|tag| tag.trim().is_empty())
                || game.match_rule.dst_port.contains(&0)
                || game.match_rule.asn.contains(&0)
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has an invalid match entry",
                    game.id
                )));
            }
            if !game.endpoint_sources.client_observed.enabled {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` must enable client_observed endpoints",
                    game.id
                )));
            }
            if let Some(ttl) = &game.endpoint_sources.client_observed.ttl {
                if !valid_duration(ttl) {
                    return Err(ProfileError::Invalid(format!(
                        "game `{}` has an invalid endpoint TTL `{ttl}`",
                        game.id
                    )));
                }
            }
            if let Some(dns) = &game.endpoint_sources.dns {
                if dns.enabled
                    && dns
                        .usage
                        .as_deref()
                        .is_some_and(|usage| usage != "label_only")
                {
                    return Err(ProfileError::Invalid(format!(
                        "game `{}` DNS endpoints must remain label_only",
                        game.id
                    )));
                }
            }
            if game.paths.candidates.is_empty()
                || game.paths.candidates.iter().any(|candidate| {
                    !(candidate == "direct"
                        || candidate.starts_with("exit:")
                        || candidate.starts_with("relay:"))
                })
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has an invalid path candidate list",
                    game.id
                )));
            }
            if !(0.0..=100.0).contains(&game.paths.hop_penalty_ms) {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` hop_penalty_ms is outside 0..=100",
                    game.id
                )));
            }
            if !(120..=3600).contains(&game.measure.window_s)
                || game.measure.blocks == 0
                || !(1..=64).contains(&game.measure.probe.ttl_max)
                || !(1..=100).contains(&game.measure.probe.rate_pps)
                || !(1..=900).contains(&game.measure.min_samples)
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has an invalid measurement window",
                    game.id
                )));
            }
            if game.measure.loaded.enabled
                && (!(0..=95).contains(&game.measure.loaded.saturate_pct)
                    || game.measure.loaded.duration_s == 0
                    || game.measure.loaded.duration_s > 600)
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has invalid loaded measurement settings",
                    game.id
                )));
            }
            if game.mtu.probe_sizes.is_empty()
                || game
                    .mtu
                    .probe_sizes
                    .iter()
                    .any(|size| !(576..=65_535).contains(size))
                || game.mtu.cache.is_empty()
                || (game.mtu.mode == MtuMode::Fixed && game.mtu.probe_sizes.len() == 1)
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` has invalid MTU settings",
                    game.id
                )));
            }
            if game.pause.targets.is_empty()
                || !(15..=240).contains(&game.pause.max_minutes)
                || !game.pause.security_exempt
            {
                return Err(ProfileError::Invalid(format!(
                    "game `{}` pause policy is invalid (security updates must stay enabled and max_minutes must be 15..=240)",
                    game.id
                )));
            }
            for slot in &game.schedule {
                if slot.days.is_empty()
                    || !valid_clock(&slot.from, false)
                    || !valid_clock(&slot.to, true)
                    || slot.from == slot.to
                {
                    return Err(ProfileError::Invalid(format!(
                        "game `{}` has an invalid schedule slot",
                        game.id
                    )));
                }
            }
        }
        let weights = &self.selection.weights;
        let weight_values = [weights.median, weights.p95, weights.loss, weights.jitter];
        if weight_values
            .iter()
            .any(|weight| !weight.is_finite() || *weight < 0.0)
            || weight_values.iter().sum::<f64>() <= 0.0
        {
            return Err(ProfileError::Invalid(
                "selection weights must be finite, non-negative and sum above zero".to_string(),
            ));
        }
        let hysteresis = &self.selection.hysteresis;
        if !hysteresis.min_gain_ms.is_finite()
            || hysteresis.min_gain_ms < 0.0
            || hysteresis.min_gain_ms > 50.0
            || !hysteresis.min_gain_pct.is_finite()
            || hysteresis.min_gain_pct < 0.0
            || !(1..=10).contains(&hysteresis.windows)
            || hysteresis.cooldown_min > 24 * 60
            || hysteresis.max_switches_per_hour > 10
        {
            return Err(ProfileError::Invalid(
                "invalid selection hysteresis settings".to_string(),
            ));
        }
        if !self.selection.disqualify.loss_pct.is_finite()
            || self.selection.disqualify.loss_pct <= 0.0
            || self.selection.disqualify.loss_pct > 100.0
        {
            return Err(ProfileError::Invalid(
                "disqualify.loss_pct must be in (0, 100]".to_string(),
            ));
        }
        if !self.claims.control_drift_ratio.is_finite()
            || !(0.1..=1.0).contains(&self.claims.control_drift_ratio)
        {
            return Err(ProfileError::Invalid(
                "claims.control_drift_ratio must be in 0.1..=1.0".to_string(),
            ));
        }
        Ok(())
    }
}

fn strip_jsonc(source: &str) -> Result<String, ProfileError> {
    let bytes = source.as_bytes();
    let mut without_comments = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            without_comments.push(byte);
            if byte == b'\\' && index + 1 < bytes.len() {
                index += 1;
                without_comments.push(bytes[index]);
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            without_comments.push(byte);
            index += 1;
        } else if byte == b'/' && bytes.get(index + 1) == Some(&b'/') {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            index += 2;
            let mut closed = false;
            while index + 1 < bytes.len() {
                if bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    index += 2;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err(ProfileError::Parse(
                    "unterminated block comment".to_string(),
                ));
            }
        } else {
            without_comments.push(byte);
            index += 1;
        }
    }
    if in_string {
        return Err(ProfileError::Parse("unterminated string".to_string()));
    }
    let bytes = without_comments;
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            output.push(byte);
            if byte == b'\\' && index + 1 < bytes.len() {
                index += 1;
                output.push(bytes[index]);
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            output.push(b'"');
            index += 1;
            continue;
        }
        if byte == b',' {
            let mut next = index + 1;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if matches!(bytes.get(next), Some(b'}' | b']')) {
                index += 1;
                continue;
            }
        }
        output.push(byte);
        index += 1;
    }
    String::from_utf8(output).map_err(|_| ProfileError::Parse("source is not UTF-8".to_string()))
}

/// Parse a JSONC gaming document and validate it.
///
/// # Errors
///
/// Returns [`ProfileError::Parse`] for malformed JSONC/JSON, or
/// [`ProfileError::Invalid`] for an invalid setting.
pub fn parse_profile(source: &str) -> Result<GamingProfile, ProfileError> {
    let text = strip_jsonc(source)?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| ProfileError::Parse(error.to_string()))?;
    let profile: GamingProfile = if value.get("gaming").is_some() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wrapper {
            #[serde(default)]
            schema: Option<String>,
            gaming: GamingProfile,
        }
        let wrapper: Wrapper = serde_json::from_value(value)
            .map_err(|error| ProfileError::Parse(error.to_string()))?;
        if let Some(schema) = wrapper.schema {
            if schema != "ordennanz.config/1" {
                return Err(ProfileError::Parse(format!(
                    "unsupported gaming schema `{schema}`"
                )));
            }
        }
        wrapper.gaming
    } else {
        serde_json::from_value(value).map_err(|error| ProfileError::Parse(error.to_string()))?
    };
    profile.validate()?;
    Ok(profile)
}
