//! The audit log: append-only by database trigger.

use rusqlite::{Connection, params};

/// One recorded action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Row identifier.
    pub id: i64,
    /// When it happened, Unix seconds.
    pub at: i64,
    /// Who did it.
    pub actor: String,
    /// What was done.
    pub action: String,
    /// Free-form detail, never a secret.
    pub detail: String,
}

/// Why an audit operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// SQLite returned an error, including the append-only triggers.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Append one entry.
///
/// # Errors
///
/// Returns the SQLite error when the insert fails.
pub fn record(
    connection: &Connection,
    actor: &str,
    action: &str,
    detail: &str,
    at: i64,
) -> Result<i64, AuditError> {
    connection.execute(
        "INSERT INTO audit (at, actor, action, detail) VALUES (?1, ?2, ?3, ?4)",
        params![at, actor, action, detail],
    )?;
    Ok(connection.last_insert_rowid())
}

/// List entries, newest first.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn list(connection: &Connection, limit: u32) -> Result<Vec<AuditEntry>, AuditError> {
    let mut statement = connection
        .prepare("SELECT id, at, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?1")?;
    let entries = statement
        .query_map([i64::from(limit)], |row| {
            Ok(AuditEntry {
                id: row.get(0)?,
                at: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                detail: row.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[test]
    fn entries_are_recorded_and_listed_newest_first() {
        let database = Database::open_in_memory().expect("migrates");
        let first = record(database.connection(), "cli", "inbound.create", "in", 10).expect("a");
        let second = record(database.connection(), "cli", "client.create", "alice", 20).expect("b");
        assert!(second > first);

        let entries = list(database.connection(), 10).expect("list");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "client.create");
        assert_eq!(entries[1].action, "inbound.create");
    }

    #[test]
    fn an_entry_cannot_be_updated_or_deleted() {
        let database = Database::open_in_memory().expect("migrates");
        let id = record(database.connection(), "cli", "inbound.create", "in", 10).expect("a");

        let updated = database
            .connection()
            .execute("UPDATE audit SET detail = 'changed' WHERE id = ?1", [id]);
        assert!(updated.is_err(), "the trigger refuses updates");

        let deleted = database
            .connection()
            .execute("DELETE FROM audit WHERE id = ?1", [id]);
        assert!(deleted.is_err(), "the trigger refuses deletes");
    }

    #[test]
    fn a_limit_is_respected() {
        let database = Database::open_in_memory().expect("migrates");
        for index in 0..5 {
            record(database.connection(), "cli", "action", "detail", index).expect("records");
        }
        assert_eq!(list(database.connection(), 2).expect("list").len(), 2);
    }
}
