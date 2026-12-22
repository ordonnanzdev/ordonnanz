//! G-09 simple mode, expert settings surface and diagnostic decomposition.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::discovery::EndpointClass;
use crate::profile::{Dscp, GameMode, GamingProfile, QueueKind};

/// One expert knob with its default, current value and changed marker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpertSetting {
    /// Dotted setting path.
    pub name: String,
    /// Default value.
    pub default: String,
    /// Current value.
    pub value: String,
    /// Whether the current value differs from the default.
    pub changed: bool,
}

/// G-09 simple-mode view: one toggle plus an honest explanation and expert surface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimpleModePlan {
    /// Master switch.
    pub switch: bool,
    /// Current mode.
    pub mode: GameMode,
    /// Plain-language explanation of what the switch does and does not claim.
    pub explanation: String,
    /// Automatic actions enabled by the toggle.
    pub actions: Vec<String>,
    /// Expert settings with changed markers (only exposed in expert mode).
    pub expert_settings: Vec<ExpertSetting>,
    /// Number of settings changed from defaults.
    pub changed_count: usize,
}

fn setting(name: &str, default: &str, value: String) -> ExpertSetting {
    ExpertSetting {
        name: name.to_string(),
        default: default.to_string(),
        changed: value != default,
        value,
    }
}

/// Produce the simple-mode toggle plan and expert settings surface.
pub fn simple_mode_plan(profile: &GamingProfile) -> SimpleModePlan {
    let explanation = if !profile.enabled {
        "Game Mode is off. Normal tunnel, kill switch and DNS leak protection remain unchanged; no game routing or background pause is applied.".to_string()
    } else {
        "Game Mode keeps your normal tunnel and leak protection, discovers the endpoints of configured games, measures direct and configured paths under idle and loaded conditions, selects the best measured path with hysteresis, and offers a bounded background pause. It never claims an improvement without an evidence bundle.".to_string()
    };
    let mut actions = Vec::new();
    if profile.enabled {
        actions.push("discover_endpoints".to_string());
        actions.push("measure_idle_and_loaded".to_string());
        actions.push("select_best_measured_candidate".to_string());
        actions.push("apply_game_dscp_and_queue_plan".to_string());
        if profile
            .games
            .iter()
            .any(|game| !game.pause.targets.is_empty())
        {
            actions.push("offer_bounded_background_pause".to_string());
        }
    }
    let first = profile.games.first();
    let mode = match profile.mode {
        GameMode::Auto => "auto",
        GameMode::Expert => "expert",
    };
    let settings = vec![
        setting("mode", "auto", mode.to_string()),
        setting(
            "measure.window_s",
            "600",
            first.map_or("600".to_string(), |game| game.measure.window_s.to_string()),
        ),
        setting(
            "measure.probe.protocol",
            "icmp",
            first.map_or("icmp".to_string(), |game| {
                format!("{:?}", game.measure.probe.protocol).to_lowercase()
            }),
        ),
        setting(
            "measure.loaded.saturate_pct",
            "80",
            first.map_or("80".to_string(), |game| {
                game.measure.loaded.saturate_pct.to_string()
            }),
        ),
        setting(
            "qos.dscp",
            "ef",
            first.map_or("ef".to_string(), |game| match game.qos.dscp {
                Dscp::Ef => "ef".to_string(),
                Dscp::Af41 => "af41".to_string(),
                Dscp::Cs4 => "cs4".to_string(),
                Dscp::None => "none".to_string(),
            }),
        ),
        setting(
            "qos.queue",
            "fq_codel",
            first.map_or("fq_codel".to_string(), |game| match game.qos.queue {
                QueueKind::FqCodel => "fq_codel".to_string(),
                QueueKind::Cake => "cake".to_string(),
                QueueKind::None => "none".to_string(),
            }),
        ),
        setting(
            "mtu.mode",
            "pmtud",
            first.map_or("pmtud".to_string(), |game| {
                format!("{:?}", game.mtu.mode).to_lowercase()
            }),
        ),
        setting(
            "selection.hysteresis.min_gain_ms",
            "6",
            format!("{}", profile.selection.hysteresis.min_gain_ms),
        ),
        setting(
            "selection.hysteresis.windows",
            "3",
            profile.selection.hysteresis.windows.to_string(),
        ),
        setting(
            "selection.max_switches_per_hour",
            "2",
            profile
                .selection
                .hysteresis
                .max_switches_per_hour
                .to_string(),
        ),
        setting(
            "paths.allow_split",
            "true",
            first.map_or("true".to_string(), |game| {
                game.paths.allow_split.to_string()
            }),
        ),
        setting(
            "pause.max_minutes",
            "120",
            first.map_or("120".to_string(), |game| game.pause.max_minutes.to_string()),
        ),
        setting(
            "pause.security_exempt",
            "true",
            first.map_or("true".to_string(), |game| {
                game.pause.security_exempt.to_string()
            }),
        ),
        setting(
            "claims.control_drift_ratio",
            "0.33",
            format!("{}", profile.claims.control_drift_ratio),
        ),
    ];
    let changed_count = settings.iter().filter(|item| item.changed).count();
    SimpleModePlan {
        switch: profile.enabled,
        mode: profile.mode,
        explanation,
        actions,
        expert_settings: settings,
        changed_count,
    }
}

/// One diagnostic decomposition term.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticTerm {
    /// Term name.
    pub name: String,
    /// Term value in milliseconds, when measurable.
    pub ms: Option<f64>,
    /// Share of the measurable total, when measurable.
    pub share: Option<f64>,
    /// Whether the title/path exposes this term.
    pub measurable: bool,
}

/// Inputs to the diagnostic decomposition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticInput {
    /// Game id.
    pub game_id: String,
    /// Observed endpoint address, when known.
    #[serde(default)]
    pub endpoint_addr: Option<SocketAddr>,
    /// Endpoint class, when known.
    #[serde(default)]
    pub endpoint_class: Option<EndpointClass>,
    /// Endpoint confidence.
    #[serde(default)]
    pub endpoint_confidence: f64,
    /// Window start.
    pub start: String,
    /// Window duration in seconds.
    pub duration_s: u32,
    /// Number of samples.
    pub samples: u32,
    /// Hop-1 median.
    #[serde(default)]
    pub hop1_ms: Option<f64>,
    /// Idle median.
    #[serde(default)]
    pub idle_ms: Option<f64>,
    /// Loaded median.
    #[serde(default)]
    pub loaded_ms: Option<f64>,
    /// Fibre floor estimate.
    #[serde(default)]
    pub fibre_floor_ms: Option<f64>,
    /// Server tick/netcode floor (usually unknown).
    #[serde(default)]
    pub server_tick_ms: Option<f64>,
    /// Verdict from an evidence bundle (`insufficient_data` without one).
    #[serde(default = "default_verdict")]
    pub verdict: String,
    /// Control window drift.
    #[serde(default)]
    pub control_drift_ms: Option<f64>,
    /// Control window drift ratio.
    #[serde(default)]
    pub control_ratio: Option<f64>,
    /// Evidence bundle hash, when present.
    #[serde(default)]
    pub evidence_bundle: Option<String>,
}

fn default_verdict() -> String {
    "insufficient_data".to_string()
}

/// Diagnostic output schema (`ordonnanz.diagnostic/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Schema tag.
    pub schema: String,
    /// Game id.
    pub game_id: String,
    /// Endpoint block.
    pub endpoint: Option<serde_json::Value>,
    /// Window block.
    pub window: serde_json::Value,
    /// Ranked terms (unmeasurable terms keep `ms: null`, never zero).
    pub terms: Vec<DiagnosticTerm>,
    /// Dominant measurable term.
    pub dominant: Option<String>,
    /// Verdict.
    pub verdict: String,
    /// Control window block.
    pub control_window: serde_json::Value,
    /// Recommended action.
    pub recommended_action: String,
    /// Evidence bundle hash.
    pub evidence_bundle: Option<String>,
}

/// Build the ranked diagnostic decomposition; unknown terms report `measurable: false`.
pub fn diagnose(input: &DiagnosticInput) -> Diagnostic {
    let loaded_delta = match (input.loaded_ms, input.idle_ms) {
        (Some(loaded), Some(idle)) => Some(loaded - idle),
        _ => None,
    };
    let detour = match (input.idle_ms, input.fibre_floor_ms) {
        (Some(idle), Some(floor)) => Some(idle - floor),
        _ => None,
    };
    let raw_terms = [
        ("hop1", input.hop1_ms),
        ("idle_rtt", input.idle_ms),
        ("loaded_delta", loaded_delta),
        ("fibre_floor", input.fibre_floor_ms),
        ("detour", detour),
        ("server_tick", input.server_tick_ms),
    ];
    let total_positive: f64 = raw_terms
        .iter()
        .filter_map(|(_, value)| *value)
        .filter(|value| *value > 0.0)
        .sum();
    let mut terms = Vec::new();
    for (name, value) in raw_terms {
        let measurable = value.is_some();
        let share = value.map(|ms| {
            if total_positive > 0.0 {
                (ms / total_positive * 100.0).round() / 100.0
            } else {
                0.0
            }
        });
        terms.push(DiagnosticTerm {
            name: name.to_string(),
            ms: value,
            share,
            measurable,
        });
    }
    let dominant = terms
        .iter()
        .filter_map(|term| {
            term.ms
                .filter(|_| term.measurable)
                .map(|ms| (term.name.as_str(), ms))
        })
        .max_by(|left, right| {
            left.1
                .partial_cmp(&right.1)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|(name, _)| name.to_string());
    let recommended_action = match dominant.as_deref() {
        Some("loaded_delta") => "apply_queue_discipline".to_string(),
        Some("detour") => "compare_best_exit".to_string(),
        Some("hop1") => "fix_local_link".to_string(),
        Some("idle_rtt") => "accept_path_floor_or_try_relay".to_string(),
        Some("fibre_floor") => "no_path_change_removes_propagation_floor".to_string(),
        Some("server_tick") => "title_netcode_floor".to_string(),
        _ => "collect_more_measurements".to_string(),
    };
    let endpoint = match (input.endpoint_addr, input.endpoint_class) {
        (Some(addr), Some(class)) => Some(serde_json::json!({
            "addr": addr.to_string(),
            "class": class,
            "confidence": input.endpoint_confidence,
        })),
        _ => None,
    };
    Diagnostic {
        schema: "ordonnanz.diagnostic/1".to_string(),
        game_id: input.game_id.clone(),
        endpoint,
        window: serde_json::json!({
            "start": input.start,
            "duration_s": input.duration_s,
            "samples": input.samples,
        }),
        terms,
        dominant,
        verdict: input.verdict.clone(),
        control_window: serde_json::json!({
            "drift_ms": input.control_drift_ms,
            "ratio": input.control_ratio,
        }),
        recommended_action,
        evidence_bundle: input.evidence_bundle.clone(),
    }
}
