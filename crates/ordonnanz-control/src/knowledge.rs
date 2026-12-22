//! Agent knowledge base (`A-03`, `A-04`): typed records with provenance and FTS5 search.
//!
//! Records are structured facts (protocol, condition, rule or measurement), never prompt
//! text. Every high-confidence record must carry a primary `https://` source and retrieval
//! date; conditions are a JSON array of condition ids; supersession references must exist.
//! `kb_search` is an FTS5 external-content table kept in sync by triggers, so lookup is typed
//! filtering first and full-text search second.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

const SEED_JSON: &str = include_str!("../seeds/knowledge-base-v1.json");

/// Record kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KbKind {
    /// A protocol property.
    Protocol,
    /// A network condition/regime.
    Condition,
    /// A routing/security rule.
    Rule,
    /// A measured result.
    Measurement,
}

impl KbKind {
    /// Storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Condition => "condition",
            Self::Rule => "rule",
            Self::Measurement => "measurement",
        }
    }

    /// Parse a storage name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "protocol" => Some(Self::Protocol),
            "condition" => Some(Self::Condition),
            "rule" => Some(Self::Rule),
            "measurement" => Some(Self::Measurement),
            _ => None,
        }
    }
}

/// Confidence level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KbConfidence {
    /// Primary source verified and measured.
    High,
    /// Documented but partially verified.
    Medium,
    /// Low-confidence observation.
    Low,
}

impl KbConfidence {
    /// Storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Parse a storage name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }
}

/// One knowledge-base record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbRecord {
    /// Stable identifier, for example `proto.vless.reality`.
    pub id: String,
    /// Record kind.
    pub kind: KbKind,
    /// One checkable sentence.
    pub claim: String,
    /// Protocol-level explanation.
    pub mechanism: String,
    /// Condition ids where the claim holds.
    #[serde(default)]
    pub conditions: Vec<String>,
    /// Confidence level.
    pub confidence: KbConfidence,
    /// Primary source URL.
    pub source_url: String,
    /// Retrieval date/time string.
    pub retrieved_at: String,
    /// Last measurement confirmation, when observed.
    #[serde(default)]
    pub observed_at: Option<String>,
    /// Previous record this replaces.
    #[serde(default)]
    pub supersedes: Option<String>,
}

/// Why a knowledge-base operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KnowledgeError {
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(String),
    /// A required field or provenance rule failed.
    #[error("invalid knowledge record `{id}`: {reason}")]
    Invalid {
        /// Record id.
        id: String,
        /// What is wrong.
        reason: String,
    },
    /// The superseded record does not exist.
    #[error("record `{0}` supersedes `{1}`, which does not exist")]
    UnknownSupersedes(String, String),
    /// The seed bundle is malformed.
    #[error("invalid knowledge seed: {0}")]
    Seed(String),
}

impl From<rusqlite::Error> for KnowledgeError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

fn validate(record: &KbRecord) -> Result<(), KnowledgeError> {
    let invalid = |reason: &str| KnowledgeError::Invalid {
        id: record.id.clone(),
        reason: reason.to_string(),
    };
    if record.id.trim().is_empty() {
        return Err(invalid("id must not be empty"));
    }
    if record.claim.trim().is_empty() || record.mechanism.trim().is_empty() {
        return Err(invalid("claim and mechanism must not be empty"));
    }
    if record.retrieved_at.trim().is_empty() {
        return Err(invalid("retrieved_at is required"));
    }
    if record.confidence == KbConfidence::High && !record.source_url.trim().starts_with("https://")
    {
        return Err(invalid(
            "high-confidence records require an https:// primary source",
        ));
    }
    if record.source_url.trim().is_empty() {
        return Err(invalid("source_url is required"));
    }
    if record
        .conditions
        .iter()
        .any(|condition| condition.trim().is_empty())
    {
        return Err(invalid("condition ids must not be empty"));
    }
    Ok(())
}

/// Insert or update one record, maintaining the FTS index through triggers.
///
/// # Errors
///
/// Returns [`KnowledgeError`] for invalid provenance/fields or a missing superseded record.
pub fn insert_record(connection: &Connection, record: &KbRecord) -> Result<(), KnowledgeError> {
    validate(record)?;
    if let Some(supersedes) = &record.supersedes {
        let exists: i64 = connection.query_row(
            "SELECT COUNT(*) FROM kb_record WHERE id = ?1",
            [supersedes],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Err(KnowledgeError::UnknownSupersedes(
                record.id.clone(),
                supersedes.clone(),
            ));
        }
    }
    let conditions = serde_json::to_string(&record.conditions)
        .map_err(|error| KnowledgeError::Seed(error.to_string()))?;
    let updated = connection.execute(
        "UPDATE kb_record SET kind = ?2, claim = ?3, mechanism = ?4, conditions = ?5,
            confidence = ?6, source_url = ?7, retrieved_at = ?8, observed_at = ?9, supersedes = ?10
         WHERE id = ?1",
        params![
            record.id,
            record.kind.as_str(),
            record.claim,
            record.mechanism,
            conditions,
            record.confidence.as_str(),
            record.source_url,
            record.retrieved_at,
            record.observed_at,
            record.supersedes
        ],
    )?;
    if updated == 0 {
        connection.execute(
            "INSERT INTO kb_record (id, kind, claim, mechanism, conditions, confidence, source_url, retrieved_at, observed_at, supersedes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                record.id,
                record.kind.as_str(),
                record.claim,
                record.mechanism,
                conditions,
                record.confidence.as_str(),
                record.source_url,
                record.retrieved_at,
                record.observed_at,
                record.supersedes
            ],
        )?;
    }
    Ok(())
}

#[derive(Debug)]
struct RawKbRecord {
    id: String,
    kind: String,
    claim: String,
    mechanism: String,
    conditions: String,
    confidence: String,
    source_url: String,
    retrieved_at: String,
    observed_at: Option<String>,
    supersedes: Option<String>,
}

fn read_raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawKbRecord> {
    Ok(RawKbRecord {
        id: row.get(0)?,
        kind: row.get(1)?,
        claim: row.get(2)?,
        mechanism: row.get(3)?,
        conditions: row.get(4)?,
        confidence: row.get(5)?,
        source_url: row.get(6)?,
        retrieved_at: row.get(7)?,
        observed_at: row.get(8)?,
        supersedes: row.get(9)?,
    })
}

fn parse_raw(raw: RawKbRecord) -> Result<KbRecord, KnowledgeError> {
    let Some(kind) = KbKind::parse(&raw.kind) else {
        return Err(KnowledgeError::Invalid {
            id: raw.id,
            reason: format!("stored kind `{}` is invalid", raw.kind),
        });
    };
    let Some(confidence) = KbConfidence::parse(&raw.confidence) else {
        return Err(KnowledgeError::Invalid {
            id: raw.id,
            reason: format!("stored confidence `{}` is invalid", raw.confidence),
        });
    };
    let conditions: Vec<String> = match serde_json::from_str(&raw.conditions) {
        Ok(value) => value,
        Err(error) => {
            return Err(KnowledgeError::Invalid {
                id: raw.id,
                reason: format!("conditions: {error}"),
            });
        }
    };
    Ok(KbRecord {
        id: raw.id,
        kind,
        claim: raw.claim,
        mechanism: raw.mechanism,
        conditions,
        confidence,
        source_url: raw.source_url,
        retrieved_at: raw.retrieved_at,
        observed_at: raw.observed_at,
        supersedes: raw.supersedes,
    })
}

/// Look up a record by id.
///
/// # Errors
///
/// Returns [`KnowledgeError`] on SQLite/stored-value failures.
pub fn get_record(connection: &Connection, id: &str) -> Result<Option<KbRecord>, KnowledgeError> {
    let raw = connection
        .query_row(
            "SELECT id, kind, claim, mechanism, conditions, confidence, source_url, retrieved_at, observed_at, supersedes
             FROM kb_record WHERE id = ?1",
            [id],
            read_raw,
        )
        .optional()?;
    raw.map(parse_raw).transpose()
}

fn collect_rows(
    mut statement: rusqlite::Statement<'_>,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<KbRecord>, KnowledgeError> {
    let rows = statement
        .query_map(params, read_raw)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(parse_raw).collect()
}

/// List records ordered by id, optionally filtered by kind.
///
/// # Errors
///
/// Returns [`KnowledgeError`] on SQLite/stored-value failures.
pub fn list_records(
    connection: &Connection,
    kind: Option<KbKind>,
) -> Result<Vec<KbRecord>, KnowledgeError> {
    let statement = match kind {
        Some(_) => connection.prepare(
            "SELECT id, kind, claim, mechanism, conditions, confidence, source_url, retrieved_at, observed_at, supersedes
             FROM kb_record WHERE kind = ?1 ORDER BY id",
        )?,
        None => connection.prepare(
            "SELECT id, kind, claim, mechanism, conditions, confidence, source_url, retrieved_at, observed_at, supersedes
             FROM kb_record ORDER BY id",
        )?,
    };
    if let Some(kind) = kind {
        collect_rows(statement, &[&kind.as_str()])
    } else {
        collect_rows(statement, &[])
    }
}

/// Search claim and mechanism text through the FTS5 index.
///
/// Query terms are quoted and joined with AND so arbitrary punctuation cannot be interpreted
/// as FTS operators.
///
/// # Errors
///
/// Returns [`KnowledgeError`] on SQLite failures or an empty query.
pub fn search_records(
    connection: &Connection,
    query: &str,
    limit: usize,
) -> Result<Vec<KbRecord>, KnowledgeError> {
    let terms: Vec<String> = query
        .split_whitespace()
        .filter(|term| !term.is_empty())
        .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
        .collect();
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let expression = terms.join(" AND ");
    let statement = connection.prepare(
        "SELECT r.id, r.kind, r.claim, r.mechanism, r.conditions, r.confidence, r.source_url,
                r.retrieved_at, r.observed_at, r.supersedes
         FROM kb_search s JOIN kb_record r ON r.rowid = s.rowid
         WHERE kb_search MATCH ?1
         ORDER BY bm25(kb_search), r.id
         LIMIT ?2",
    )?;
    let limit = i64::try_from(limit.clamp(1, 100)).unwrap_or(100);
    collect_rows(statement, &[&expression, &limit])
}

/// Seed report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbSeedReport {
    /// Records inserted/updated.
    pub records: usize,
}

#[derive(Debug, Deserialize)]
struct SeedFile {
    schema: u32,
    records: Vec<KbRecord>,
}

/// Validate and insert the bundled knowledge-base seed atomically.
///
/// # Errors
///
/// Returns [`KnowledgeError`] for a malformed seed, validation failure or missing supersedes
/// target. On error the transaction rolls back.
pub fn seed_bundled(connection: &Connection) -> Result<KbSeedReport, KnowledgeError> {
    let seed: SeedFile =
        serde_json::from_str(SEED_JSON).map_err(|error| KnowledgeError::Seed(error.to_string()))?;
    if seed.schema != 1 {
        return Err(KnowledgeError::Seed(format!(
            "unsupported knowledge seed schema {}",
            seed.schema
        )));
    }
    for record in &seed.records {
        validate(record)?;
    }
    let transaction = connection.unchecked_transaction()?;
    for record in &seed.records {
        insert_record(&transaction, record)?;
    }
    transaction.commit()?;
    Ok(KbSeedReport {
        records: seed.records.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/agentic/kb-seed.json");

    #[test]
    fn bundled_seed_matches_fixture_and_has_provenance() {
        assert_eq!(SEED_JSON, FIXTURE);
        let database = Database::open_in_memory().expect("migrates");
        let report = seed_bundled(database.connection()).expect("seeds");
        assert!(report.records >= 6);
        let records = list_records(database.connection(), None).expect("list");
        assert_eq!(records.len(), report.records);
        for record in &records {
            assert!(!record.source_url.trim().is_empty());
            assert!(!record.retrieved_at.trim().is_empty());
            if record.confidence == KbConfidence::High {
                assert!(
                    record.source_url.starts_with("https://"),
                    "{} needs a primary https source",
                    record.id
                );
            }
            assert!(
                record.supersedes.is_none()
                    || records
                        .iter()
                        .any(|candidate| Some(&candidate.id) == record.supersedes.as_ref())
            );
        }
        // Seeding is idempotent.
        seed_bundled(database.connection()).expect("seeds again");
        assert_eq!(
            list_records(database.connection(), None)
                .expect("list")
                .len(),
            report.records
        );

        let protocols =
            list_records(database.connection(), Some(KbKind::Protocol)).expect("filter");
        assert!(
            protocols
                .iter()
                .any(|record| record.id == "proto.vless.reality")
        );
        assert!(
            protocols
                .iter()
                .all(|record| record.kind == KbKind::Protocol)
        );
    }

    #[test]
    fn fts_search_finds_claims_and_tracks_updates_and_deletes() {
        let database = Database::open_in_memory().expect("migrates");
        seed_bundled(database.connection()).expect("seeds");
        let results = search_records(database.connection(), "REALITY SNI", 10).expect("search");
        assert!(
            results
                .iter()
                .any(|record| record.id == "proto.vless.reality"),
            "{results:?}"
        );
        assert!(
            search_records(database.connection(), "   ", 10)
                .expect("empty")
                .is_empty()
        );

        let mut updated = get_record(database.connection(), "proto.wireguard")
            .expect("get")
            .expect("record");
        updated.claim = "WireGuard has distinctive fixed-size handshake messages".to_string();
        insert_record(database.connection(), &updated).expect("update");
        let found = search_records(database.connection(), "distinctive", 10).expect("search");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "proto.wireguard");
        database
            .connection()
            .execute("DELETE FROM kb_record WHERE id = 'proto.wireguard'", [])
            .expect("delete");
        assert!(
            search_records(database.connection(), "distinctive", 10)
                .expect("search")
                .is_empty()
        );
        assert!(
            get_record(database.connection(), "proto.wireguard")
                .expect("get")
                .is_none()
        );
    }

    #[test]
    fn validation_refuses_unsourced_high_confidence_and_dangling_supersedes() {
        let database = Database::open_in_memory().expect("migrates");
        let base = KbRecord {
            id: "proto.test".to_string(),
            kind: KbKind::Protocol,
            claim: "claim".to_string(),
            mechanism: "mechanism".to_string(),
            conditions: vec!["condition.sni-filtering".to_string()],
            confidence: KbConfidence::High,
            source_url: "http://example.invalid/kb".to_string(),
            retrieved_at: "2026-12-14".to_string(),
            observed_at: None,
            supersedes: None,
        };
        assert!(matches!(
            insert_record(database.connection(), &base),
            Err(KnowledgeError::Invalid { .. })
        ));
        let mut medium = base.clone();
        medium.confidence = KbConfidence::Medium;
        medium.supersedes = Some("missing.record".to_string());
        assert!(matches!(
            insert_record(database.connection(), &medium),
            Err(KnowledgeError::UnknownSupersedes(_, _))
        ));
        assert!(
            get_record(database.connection(), "proto.test")
                .expect("get")
                .is_none()
        );
    }
}
