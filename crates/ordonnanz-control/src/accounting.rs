//! Per-user accounting samples and export (`O-03`).
//!
//! Every closed client flow records one timestamped sample alongside the client's running
//! usage. Export aggregates samples into raw, hourly or daily windows with a stable JSON
//! shape and deterministic ordering by `(email, sampled_at)`; samples older than a retention
//! cutoff can be pruned without touching cumulative client usage.

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// Time window used when exporting samples.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountingWindow {
    /// Each sample timestamp.
    #[default]
    Raw,
    /// Group by UTC hour (`YYYY-MM-DDTHH`).
    Hour,
    /// Group by UTC day (`YYYY-MM-DD`).
    Day,
}

impl AccountingWindow {
    /// Stable name used by the API and JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    /// Parse a query value.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "raw" => Some(Self::Raw),
            "hour" => Some(Self::Hour),
            "day" => Some(Self::Day),
            _ => None,
        }
    }
}

/// One exported series point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeriesPoint {
    /// Client email.
    pub email: String,
    /// Sample timestamp or window key.
    pub sampled_at: String,
    /// Bytes uploaded in the window.
    pub up_bytes: u64,
    /// Bytes downloaded in the window.
    pub down_bytes: u64,
}

/// Query for one export.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportQuery {
    /// Inclusive lower bound on `sampled_at`, when given.
    pub from: Option<String>,
    /// Inclusive upper bound on `sampled_at`, when given.
    pub to: Option<String>,
    /// Aggregation window.
    pub window: AccountingWindow,
}

/// Why accounting failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountingError {
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(String),
    /// The client named by a sample does not exist.
    #[error("client `{0}` does not exist")]
    UnknownClient(String),
    /// A window value is not raw, hour or day.
    #[error("unsupported accounting window `{0}`")]
    InvalidWindow(String),
}

impl From<rusqlite::Error> for AccountingError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

/// Format Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` for deterministic sample timestamps.
pub fn timestamp_utc(unix_seconds: i64) -> String {
    let seconds = unix_seconds.max(0);
    let days = seconds / 86_400;
    let time = seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let hour = time / 3600;
    let minute = (time % 3600) / 60;
    let second = time % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Record one usage observation for a client at a timestamp.
///
/// # Errors
///
/// Returns [`AccountingError::UnknownClient`] when the email has no client row.
pub fn record_sample(
    connection: &Connection,
    email: &str,
    sampled_at: &str,
    up_bytes: u64,
    down_bytes: u64,
) -> Result<(), AccountingError> {
    let client_id: Option<i64> = connection
        .query_row("SELECT id FROM clients WHERE email = ?1", [email], |row| {
            row.get(0)
        })
        .optional()?;
    let Some(client_id) = client_id else {
        return Err(AccountingError::UnknownClient(email.to_string()));
    };
    let up = i64::try_from(up_bytes).unwrap_or(i64::MAX);
    let down = i64::try_from(down_bytes).unwrap_or(i64::MAX);
    connection.execute(
        "INSERT INTO traffic_sample (client_id, sampled_at, up_bytes, down_bytes)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(client_id, sampled_at) DO UPDATE SET
            up_bytes = up_bytes + excluded.up_bytes,
            down_bytes = down_bytes + excluded.down_bytes",
        params![client_id, sampled_at, up, down],
    )?;
    Ok(())
}

/// Add usage to the client row and record a timestamped sample in one call.
///
/// # Errors
///
/// Returns [`AccountingError`] when the client is missing or SQLite fails.
pub fn record_usage(
    connection: &Connection,
    email: &str,
    up_bytes: u64,
    down_bytes: u64,
    now_unix: i64,
) -> Result<(), AccountingError> {
    crate::clients::add_usage(connection, email, up_bytes.saturating_add(down_bytes))
        .map_err(|error| AccountingError::Sqlite(error.to_string()))?;
    record_sample(
        connection,
        email,
        &timestamp_utc(now_unix),
        up_bytes,
        down_bytes,
    )
}

/// Export samples across clients for the requested filter and window.
///
/// # Errors
///
/// Returns [`AccountingError::InvalidWindow`] for an unknown window name.
pub fn export(
    connection: &Connection,
    window: &str,
    from: Option<&str>,
    to: Option<&str>,
) -> Result<Vec<SeriesPoint>, AccountingError> {
    let window = AccountingWindow::parse(window)
        .ok_or_else(|| AccountingError::InvalidWindow(window.to_string()))?;
    let mut statement = connection.prepare(
        "SELECT c.email, t.sampled_at, t.up_bytes, t.down_bytes
         FROM traffic_sample t JOIN clients c ON c.id = t.client_id
         ORDER BY c.email, t.sampled_at",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut grouped: std::collections::BTreeMap<(String, String), (u64, u64)> =
        std::collections::BTreeMap::new();
    for (email, sampled_at, up, down) in rows {
        if from.is_some_and(|start| sampled_at.as_str() < start)
            || to.is_some_and(|end| sampled_at.as_str() > end)
        {
            continue;
        }
        let key = match window {
            AccountingWindow::Raw => sampled_at.clone(),
            AccountingWindow::Hour => sampled_at.chars().take(13).collect(),
            AccountingWindow::Day => sampled_at.chars().take(10).collect(),
        };
        let entry = grouped.entry((email, key)).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(u64::try_from(up).unwrap_or(0));
        entry.1 = entry.1.saturating_add(u64::try_from(down).unwrap_or(0));
    }
    Ok(grouped
        .into_iter()
        .map(
            |((email, sampled_at), (up_bytes, down_bytes))| SeriesPoint {
                email,
                sampled_at,
                up_bytes,
                down_bytes,
            },
        )
        .collect())
}

/// Delete samples strictly older than `cutoff`.
///
/// # Errors
///
/// Returns SQLite errors.
pub fn prune_before(connection: &Connection, cutoff: &str) -> Result<usize, AccountingError> {
    let deleted =
        connection.execute("DELETE FROM traffic_sample WHERE sampled_at < ?1", [cutoff])?;
    Ok(deleted)
}

use rusqlite::OptionalExtension as _;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        samples: Vec<FixtureSample>,
        expected_raw: Vec<SeriesPoint>,
        expected_hour: Vec<SeriesPoint>,
        expected_day: Vec<SeriesPoint>,
    }

    #[derive(Debug, Deserialize)]
    struct FixtureSample {
        email: String,
        sampled_at: String,
        up_bytes: u64,
        down_bytes: u64,
    }

    #[test]
    fn accounting_fixture_exports_raw_hour_and_day_series() {
        let raw = include_str!("../../../tests/fixtures/accounting/samples.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture");
        let database = Database::open_in_memory().expect("migrates");
        database
            .connection()
            .execute(
                "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('in', 'vless', 0)",
                [],
            )
            .expect("inbound");
        let secret = ordonnanz_core::Secret::new(b"secret".to_vec());
        for email in ["alice@example", "bob@example"] {
            crate::clients::create(database.connection(), email, 1, &secret, 0).expect("client");
        }
        for sample in &fixture.samples {
            record_sample(
                database.connection(),
                &sample.email,
                &sample.sampled_at,
                sample.up_bytes,
                sample.down_bytes,
            )
            .expect("records");
        }
        for (window, expected) in [
            ("raw", &fixture.expected_raw),
            ("hour", &fixture.expected_hour),
            ("day", &fixture.expected_day),
        ] {
            let exported = export(database.connection(), window, None, None).expect("exports");
            assert_eq!(&exported, expected, "window {window}");
        }
        let filtered = export(
            database.connection(),
            "raw",
            Some("2026-12-15T12:00:00Z"),
            Some("2026-12-15T12:00:00Z"),
        )
        .expect("filters");
        assert_eq!(filtered.len(), 2);
        assert!(export(database.connection(), "week", None, None).is_err());
        assert!(record_sample(database.connection(), "missing", "t", 1, 1).is_err());
        assert_eq!(
            prune_before(database.connection(), "2026-12-15T12:01:00Z").expect("prunes"),
            2
        );
        record_usage(database.connection(), "alice@example", 7, 8, 1_797_336_000).expect("usage");
        let alice = crate::clients::get(database.connection(), "alice@example")
            .expect("query")
            .expect("client");
        assert_eq!(alice.used_bytes, 15);
        assert_eq!(timestamp_utc(1_797_336_000), "2026-12-15T12:00:00Z");
    }
}
