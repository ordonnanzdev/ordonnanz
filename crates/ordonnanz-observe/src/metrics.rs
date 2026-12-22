//! A small metrics registry with deterministic Prometheus text exposition (O-01).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Counter or gauge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetricKind {
    /// Monotonic counter.
    Counter,
    /// Value that can go up and down.
    Gauge,
}

impl MetricKind {
    /// The Prometheus type name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

/// Why a metric operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MetricError {
    /// A metric name violates `[a-zA-Z_:][a-zA-Z0-9_:]*`.
    #[error("invalid metric name `{0}`")]
    InvalidName(String),
    /// A label name violates `[a-zA-Z_][a-zA-Z0-9_]*`.
    #[error("invalid label name `{0}`")]
    InvalidLabelName(String),
    /// The same label name appeared twice on one sample.
    #[error("duplicate label `{0}`")]
    DuplicateLabel(String),
    /// The metric already exists with another kind or help text.
    #[error("metric `{0}` is already registered with a different kind or help")]
    Conflict(String),
    /// A counter cannot be set backwards or directly.
    #[error("`{0}` is a counter; use increment")]
    CounterSet(String),
}

/// One exported metric sample for persistence and recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSample {
    /// Metric name.
    pub name: String,
    /// Help text.
    pub help: String,
    /// Counter or gauge.
    pub kind: MetricKind,
    /// Sorted labels.
    pub labels: Vec<(String, String)>,
    /// Sample value.
    pub value: u64,
}

#[derive(Debug)]
struct Family {
    help: String,
    kind: MetricKind,
    series: BTreeMap<Vec<(String, String)>, u64>,
}

/// Thread-safe metric registry.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    families: Mutex<BTreeMap<String, Family>>,
}

fn valid_metric_name(name: &str) -> bool {
    let mut characters = name.chars();
    match characters.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' || first == ':' => {}
        _ => return false,
    }
    characters
        .all(|character| character.is_ascii_alphanumeric() || character == '_' || character == ':')
}

fn valid_label_name(name: &str) -> bool {
    let mut characters = name.chars();
    match characters.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn normalize_labels(labels: &[(&str, &str)]) -> Result<Vec<(String, String)>, MetricError> {
    let mut normalized: Vec<(String, String)> = Vec::with_capacity(labels.len());
    for (name, value) in labels {
        if !valid_label_name(name) {
            return Err(MetricError::InvalidLabelName((*name).to_string()));
        }
        if normalized.iter().any(|(existing, _)| existing == name) {
            return Err(MetricError::DuplicateLabel((*name).to_string()));
        }
        normalized.push(((*name).to_string(), (*value).to_string()));
    }
    normalized.sort();
    Ok(normalized)
}

impl MetricsRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a counter with help text.
    ///
    /// # Errors
    ///
    /// Returns [`MetricError`] for an invalid name or a conflicting registration.
    pub fn register_counter(&self, name: &str, help: &str) -> Result<(), MetricError> {
        self.register(name, help, MetricKind::Counter)
    }

    /// Register a gauge with help text.
    ///
    /// # Errors
    ///
    /// Returns [`MetricError`] for an invalid name or a conflicting registration.
    pub fn register_gauge(&self, name: &str, help: &str) -> Result<(), MetricError> {
        self.register(name, help, MetricKind::Gauge)
    }

    fn register(&self, name: &str, help: &str, kind: MetricKind) -> Result<(), MetricError> {
        if !valid_metric_name(name) {
            return Err(MetricError::InvalidName(name.to_string()));
        }
        let mut families = match self.families.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = families.get(name) {
            if existing.kind != kind || existing.help != help {
                return Err(MetricError::Conflict(name.to_string()));
            }
            return Ok(());
        }
        families.insert(
            name.to_string(),
            Family {
                help: help.to_string(),
                kind,
                series: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Increment a counter sample by one, registering the counter when absent.
    ///
    /// # Errors
    ///
    /// Returns [`MetricError`] for invalid labels or when the name is a gauge.
    pub fn increment(&self, name: &str, labels: &[(&str, &str)]) -> Result<u64, MetricError> {
        self.add(name, labels, 1)
    }

    /// Add `value` to a counter sample.
    ///
    /// # Errors
    ///
    /// Returns [`MetricError`] for invalid labels or when the name is a gauge.
    pub fn add(&self, name: &str, labels: &[(&str, &str)], value: u64) -> Result<u64, MetricError> {
        if !valid_metric_name(name) {
            return Err(MetricError::InvalidName(name.to_string()));
        }
        let labels = normalize_labels(labels)?;
        let mut families = match self.families.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let family = families.entry(name.to_string()).or_insert_with(|| Family {
            help: String::new(),
            kind: MetricKind::Counter,
            series: BTreeMap::new(),
        });
        if family.kind != MetricKind::Counter {
            return Err(MetricError::Conflict(name.to_string()));
        }
        let sample = family.series.entry(labels).or_insert(0);
        *sample = sample.saturating_add(value);
        Ok(*sample)
    }

    /// Set a gauge sample, registering the gauge when absent.
    ///
    /// # Errors
    ///
    /// Returns [`MetricError`] for invalid labels, when the name is a counter, or when the
    /// name was registered as a gauge.
    pub fn set(&self, name: &str, labels: &[(&str, &str)], value: u64) -> Result<(), MetricError> {
        if !valid_metric_name(name) {
            return Err(MetricError::InvalidName(name.to_string()));
        }
        let labels = normalize_labels(labels)?;
        let mut families = match self.families.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(family) = families.get(name) {
            if family.kind == MetricKind::Counter {
                return Err(MetricError::CounterSet(name.to_string()));
            }
        }
        let family = families.entry(name.to_string()).or_insert_with(|| Family {
            help: String::new(),
            kind: MetricKind::Gauge,
            series: BTreeMap::new(),
        });
        family.series.insert(labels, value);
        Ok(())
    }

    /// Read one sample.
    pub fn value(&self, name: &str, labels: &[(&str, &str)]) -> Option<u64> {
        let Ok(labels) = normalize_labels(labels) else {
            return None;
        };
        let families = match self.families.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        families
            .get(name)
            .and_then(|family| family.series.get(&labels).copied())
    }

    /// Export every sample deterministically for persistence across daemon restarts.
    pub fn export(&self) -> Vec<MetricSample> {
        let families = match self.families.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut samples = Vec::new();
        for (name, family) in families.iter() {
            for (labels, value) in &family.series {
                samples.push(MetricSample {
                    name: name.clone(),
                    help: family.help.clone(),
                    kind: family.kind,
                    labels: labels.clone(),
                    value: *value,
                });
            }
        }
        samples
    }

    /// Restore exported samples, preserving counters and gauges exactly.
    ///
    /// # Errors
    ///
    /// Returns [MetricError] when a restored sample conflicts or has an invalid name.
    pub fn restore(&self, samples: &[MetricSample]) -> Result<(), MetricError> {
        for sample in samples {
            if !valid_metric_name(&sample.name) {
                return Err(MetricError::InvalidName(sample.name.clone()));
            }
            let mut families = match self.families.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let family = families
                .entry(sample.name.clone())
                .or_insert_with(|| Family {
                    help: sample.help.clone(),
                    kind: sample.kind,
                    series: BTreeMap::new(),
                });
            if family.kind != sample.kind || family.help != sample.help {
                return Err(MetricError::Conflict(sample.name.clone()));
            }
            family.series.insert(sample.labels.clone(), sample.value);
        }
        Ok(())
    }

    /// Render Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render(&self) -> String {
        let families = match self.families.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut output = String::new();
        for (name, family) in families.iter() {
            if !family.help.is_empty() {
                let _ = writeln!(output, "# HELP {name} {}", escape_help(&family.help));
            }
            let _ = writeln!(output, "# TYPE {name} {}", family.kind.as_str());
            for (labels, value) in &family.series {
                if labels.is_empty() {
                    let _ = writeln!(output, "{name} {value}");
                } else {
                    let rendered: Vec<String> = labels
                        .iter()
                        .map(|(key, value)| format!("{key}=\"{}\"", escape_label_value(value)))
                        .collect();
                    let _ = writeln!(output, "{name}{{{}}} {value}", rendered.join(","));
                }
            }
        }
        output
    }
}

/// The content type Prometheus scrapers expect.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4";

fn escape_label_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn escape_help(help: &str) -> String {
    help.replace('\\', "\\\\").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_gauges_render_deterministically() {
        let registry = MetricsRegistry::new();
        registry
            .register_counter("ordonnanz_requests_total", "Requests served.")
            .expect("register");
        registry
            .register_gauge("ordonnanz_open_connections", "Open flows.")
            .expect("gauge");
        registry
            .increment(
                "ordonnanz_requests_total",
                &[("status", "200"), ("method", "GET"), ("path", "/healthz")],
            )
            .expect("inc");
        registry
            .increment(
                "ordonnanz_requests_total",
                &[
                    ("method", "POST"),
                    ("path", "/api/v1/clients"),
                    ("status", "201"),
                ],
            )
            .expect("inc");
        registry
            .increment(
                "ordonnanz_requests_total",
                &[("method", "GET"), ("path", "/healthz"), ("status", "200")],
            )
            .expect("inc");
        registry
            .set("ordonnanz_open_connections", &[], 7)
            .expect("gauge set");
        registry
            .set("auto_registered_gauge", &[("kind", "test")], 3)
            .expect("auto gauge");
        registry
            .add("auto_registered_counter", &[], 5)
            .expect("auto counter");

        let rendered = registry.render();
        let expected = "\
# TYPE auto_registered_counter counter\n\
auto_registered_counter 5\n\
# TYPE auto_registered_gauge gauge\n\
auto_registered_gauge{kind=\"test\"} 3\n\
# HELP ordonnanz_open_connections Open flows.\n\
# TYPE ordonnanz_open_connections gauge\n\
ordonnanz_open_connections 7\n\
# HELP ordonnanz_requests_total Requests served.\n\
# TYPE ordonnanz_requests_total counter\n\
ordonnanz_requests_total{method=\"GET\",path=\"/healthz\",status=\"200\"} 2\n\
ordonnanz_requests_total{method=\"POST\",path=\"/api/v1/clients\",status=\"201\"} 1\n";
        assert_eq!(rendered, expected);
        assert_eq!(
            registry.value(
                "ordonnanz_requests_total",
                &[("path", "/healthz"), ("method", "GET"), ("status", "200")]
            ),
            Some(2)
        );
    }

    #[test]
    fn label_values_are_escaped_and_bad_names_are_refused() {
        let registry = MetricsRegistry::new();
        registry
            .set("metric", &[("label", "a\"b\\c\nd")], 1)
            .expect("set");
        assert!(
            registry
                .render()
                .contains("metric{label=\"a\\\"b\\\\c\\nd\"} 1")
        );

        assert_eq!(
            registry.increment("bad-name", &[]),
            Err(MetricError::InvalidName("bad-name".to_string()))
        );
        assert_eq!(
            registry.increment("ok_metric", &[("bad-label", "1")]),
            Err(MetricError::InvalidLabelName("bad-label".to_string()))
        );
        assert_eq!(
            registry.increment("ok_metric", &[("x", "1"), ("x", "2")]),
            Err(MetricError::DuplicateLabel("x".to_string()))
        );

        registry
            .register_counter("counter_a", "help")
            .expect("register");
        assert_eq!(
            registry.set("counter_a", &[], 1),
            Err(MetricError::CounterSet("counter_a".to_string()))
        );
        assert_eq!(
            registry.register_counter("counter_a", "other help"),
            Err(MetricError::Conflict("counter_a".to_string()))
        );
        assert_eq!(
            registry.register_counter("bad name", "help"),
            Err(MetricError::InvalidName("bad name".to_string()))
        );
    }

    #[test]
    fn concurrent_increments_do_not_lose_samples() {
        let registry = std::sync::Arc::new(MetricsRegistry::new());
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let registry = std::sync::Arc::clone(&registry);
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        registry
                            .increment("hits_total", &[("worker", "any")])
                            .expect("increment");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("worker");
        }
        assert_eq!(
            registry.value("hits_total", &[("worker", "any")]),
            Some(2000)
        );
    }
}
