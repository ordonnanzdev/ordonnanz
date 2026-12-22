//! G-03 measurement suite: idle/loaded RTT, jitter, loss over a fixed window and a
//! deterministic scripted harness for a known baseline.

use serde::{Deserialize, Serialize};

/// Aggregate statistics for one condition window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    /// Median round-trip time in milliseconds.
    pub median_ms: f64,
    /// Nearest-rank 95th percentile round-trip time in milliseconds.
    pub p95_ms: f64,
    /// Lost sample percentage.
    pub loss_pct: f64,
    /// RFC 3550 interarrival jitter in milliseconds.
    pub jitter_ms: f64,
    /// Total sample slots (replies + losses).
    pub n: u32,
}

impl Stats {
    /// Compute median, p95, loss and jitter from a sample trace (`None` = lost probe).
    pub fn compute(samples: &[Option<f64>]) -> Self {
        let mut values: Vec<f64> = samples
            .iter()
            .filter_map(|sample| sample.filter(|value| value.is_finite()))
            .collect();
        values.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
        let n = u32::try_from(samples.len()).unwrap_or(u32::MAX);
        let received = values.len();
        let loss_pct = if n == 0 {
            0.0
        } else {
            ((samples.len() - received) as f64 / f64::from(n)) * 100.0
        };
        let median_ms = if values.is_empty() {
            0.0
        } else if values.len() % 2 == 1 {
            values[values.len() / 2]
        } else {
            (values[values.len() / 2 - 1] + values[values.len() / 2]) / 2.0
        };
        let p95_ms = if values.is_empty() {
            0.0
        } else {
            let rank = ((values.len() as f64) * 0.95).ceil() as usize;
            values[rank.saturating_sub(1).min(values.len() - 1)]
        };
        let jitter_ms = rfc3550_jitter(samples);
        Self {
            median_ms,
            p95_ms,
            loss_pct,
            jitter_ms,
            n,
        }
    }
}

/// RFC 3550 interarrival jitter: `J += (|D| - J) / 16` over consecutive replies;
/// missing replies reset the previous sample.
pub fn rfc3550_jitter(samples: &[Option<f64>]) -> f64 {
    let mut jitter = 0.0_f64;
    let mut previous: Option<f64> = None;
    for sample in samples {
        match sample {
            Some(value) if value.is_finite() => {
                if let Some(prior) = previous {
                    let deviation = (value - prior).abs();
                    jitter += (deviation - jitter) / 16.0;
                }
                previous = Some(*value);
            }
            _ => previous = None,
        }
    }
    jitter
}

/// Time window metadata for a measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementWindow {
    /// Window start timestamp (RFC 3339 string from the scripted trace).
    pub start: String,
    /// Duration in seconds.
    pub duration_s: u32,
    /// Number of sample slots.
    pub samples: u32,
}

/// Scripted probe trace consumed by the deterministic harness.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeTrace {
    /// Path/candidate name.
    pub path: String,
    /// Window start timestamp.
    pub start: String,
    /// Window duration in seconds.
    pub duration_s: u32,
    /// Probe protocol label.
    pub protocol: String,
    /// Endpoint under test.
    pub endpoint: String,
    /// Idle RTT samples (`null` = loss).
    pub samples: Vec<Option<f64>>,
    /// Optional loaded RTT samples.
    #[serde(default)]
    pub loaded_samples: Option<Vec<Option<f64>>>,
    /// Optional hop-1 median.
    #[serde(default)]
    pub hop1_ms: Option<f64>,
    /// Optional destination per-hop median.
    #[serde(default)]
    pub destination_ttl_ms: Option<f64>,
}

/// Result of measuring one candidate path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasuredPath {
    /// Candidate path name.
    pub path: String,
    /// Window metadata.
    pub window: MeasurementWindow,
    /// Idle condition statistics.
    pub idle: Stats,
    /// Loaded condition statistics, when measured.
    pub loaded: Option<Stats>,
    /// Hop-1 median if per-hop probes ran.
    pub hop1_ms: Option<f64>,
    /// Destination TTL probe median if per-hop probes ran.
    pub destination_ttl_ms: Option<f64>,
}

/// Deterministically measure a scripted trace.
///
/// # Errors
///
/// Returns an error string when the declared window and sample count are inconsistent:
/// duration must be positive, and idle/loaded traces must be non-empty.
pub fn measure_trace(trace: &ProbeTrace) -> Result<MeasuredPath, String> {
    if trace.duration_s == 0 {
        return Err("measurement window duration must be positive".to_string());
    }
    if trace.samples.is_empty() {
        return Err("measurement trace needs at least one idle sample".to_string());
    }
    if trace.loaded_samples.as_ref().is_some_and(Vec::is_empty) {
        return Err("loaded sample trace must not be empty when present".to_string());
    }
    let samples = u32::try_from(trace.samples.len()).map_err(|_| "too many samples".to_string())?;
    let idle = Stats::compute(&trace.samples);
    let loaded = trace.loaded_samples.as_deref().map(Stats::compute);
    Ok(MeasuredPath {
        path: trace.path.clone(),
        window: MeasurementWindow {
            start: trace.start.clone(),
            duration_s: trace.duration_s,
            samples,
        },
        idle,
        loaded,
        hop1_ms: trace.hop1_ms,
        destination_ttl_ms: trace.destination_ttl_ms,
    })
}
