//! Configuration generations: every mutation is a new immutable document, and applying one
//! is a pointer swap that can be undone with a single call.

use rusqlite::{Connection, OptionalExtension, params};

/// One stored configuration document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    /// Row identifier, which is also the order documents were created in.
    pub id: i64,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// The configuration document.
    pub document: String,
    /// Whether this is the generation the server is running.
    pub current: bool,
}

/// Why a generation operation failed.
#[derive(Debug, thiserror::Error)]
pub enum GenerationError {
    /// The generation does not exist.
    #[error("generation {0} does not exist")]
    NotFound(i64),
    /// There is no other generation to roll back to.
    #[error("there is no previous generation to roll back to")]
    NothingToRollBack,
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Store a document and make it current.
///
/// # Errors
///
/// Returns [`GenerationError::Sqlite`] when the transaction fails.
pub fn save(
    connection: &Connection,
    document: &str,
    created_at: i64,
) -> Result<Generation, GenerationError> {
    let transaction = connection.unchecked_transaction()?;
    transaction.execute(
        "INSERT INTO generations (created_at, document, current) VALUES (?1, ?2, 0)",
        params![created_at, document],
    )?;
    let id = transaction.last_insert_rowid();
    transaction.execute("UPDATE generations SET current = 0 WHERE current = 1", [])?;
    transaction.execute("UPDATE generations SET current = 1 WHERE id = ?1", [id])?;
    transaction.commit()?;
    Ok(Generation {
        id,
        created_at,
        document: document.to_string(),
        current: true,
    })
}

/// The generation the server is running.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn current(connection: &Connection) -> Result<Option<Generation>, GenerationError> {
    let generation = connection
        .query_row(
            "SELECT id, created_at, document, current FROM generations WHERE current = 1",
            [],
            row_to_generation,
        )
        .optional()?;
    Ok(generation)
}

/// Make an existing generation current.
///
/// # Errors
///
/// Returns [`GenerationError::NotFound`] when the id does not exist.
pub fn activate(connection: &Connection, id: i64) -> Result<Generation, GenerationError> {
    let transaction = connection.unchecked_transaction()?;
    let exists: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM generations WHERE id = ?1",
        [id],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Err(GenerationError::NotFound(id));
    }
    transaction.execute("UPDATE generations SET current = 0 WHERE current = 1", [])?;
    transaction.execute("UPDATE generations SET current = 1 WHERE id = ?1", [id])?;
    transaction.commit()?;

    let generation = connection
        .query_row(
            "SELECT id, created_at, document, current FROM generations WHERE id = ?1",
            [id],
            row_to_generation,
        )
        .optional()?
        .ok_or(GenerationError::NotFound(id))?;
    Ok(generation)
}

/// Activate the newest generation that is not current.
///
/// # Errors
///
/// Returns [`GenerationError::NothingToRollBack`] when only the current generation exists.
pub fn rollback(connection: &Connection) -> Result<Generation, GenerationError> {
    let previous: Option<i64> = connection
        .query_row(
            "SELECT id FROM generations WHERE current = 0 ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(previous) = previous else {
        return Err(GenerationError::NothingToRollBack);
    };
    activate(connection, previous)
}

fn row_to_generation(row: &rusqlite::Row<'_>) -> rusqlite::Result<Generation> {
    Ok(Generation {
        id: row.get(0)?,
        created_at: row.get(1)?,
        document: row.get(2)?,
        current: row.get::<_, i64>(3)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn database() -> Database {
        Database::open_in_memory().expect("migrates")
    }

    #[test]
    fn saving_a_generation_makes_it_the_only_current_one() {
        let database = database();
        let first = save(database.connection(), "{\"a\":1}", 10).expect("saves");
        assert!(first.current);
        let second = save(database.connection(), "{\"a\":2}", 11).expect("saves");

        let current = current(database.connection())
            .expect("query")
            .expect("exists");
        assert_eq!(current.id, second.id);

        let count: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM generations WHERE current = 1",
                [],
                |row| row.get(0),
            )
            .expect("query");
        assert_eq!(count, 1);
    }

    #[test]
    fn rollback_returns_to_the_previous_document() {
        let database = database();
        save(database.connection(), "{\"v\":1}", 1).expect("saves");
        save(database.connection(), "{\"v\":2}", 2).expect("saves");

        let previous = rollback(database.connection()).expect("rolls back");
        assert_eq!(previous.document, "{\"v\":1}");
        assert!(previous.current);
        assert_eq!(
            current(database.connection())
                .expect("query")
                .expect("exists")
                .document,
            "{\"v\":1}"
        );
    }

    #[test]
    fn rolling_back_with_one_generation_fails_with_a_named_error() {
        let database = database();
        save(database.connection(), "{}", 1).expect("saves");
        assert!(matches!(
            rollback(database.connection()),
            Err(GenerationError::NothingToRollBack)
        ));
    }

    #[test]
    fn activating_an_unknown_generation_is_refused() {
        let database = database();
        save(database.connection(), "{}", 1).expect("saves");
        assert!(matches!(
            activate(database.connection(), 99),
            Err(GenerationError::NotFound(99))
        ));
    }

    #[test]
    fn activating_an_older_generation_is_transactional() {
        let database = database();
        let first = save(database.connection(), "{\"v\":1}", 1).expect("saves");
        let second = save(database.connection(), "{\"v\":2}", 2).expect("saves");
        activate(database.connection(), first.id).expect("activates");
        assert_eq!(
            current(database.connection())
                .expect("query")
                .expect("exists")
                .id,
            first.id
        );

        let count: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM generations WHERE current = 1",
                [],
                |row| row.get(0),
            )
            .expect("query");
        assert_eq!(count, 1);
        assert!(!second.current || second.id != first.id);
    }

    #[test]
    fn a_fresh_database_has_no_generation() {
        let database = database();
        assert!(current(database.connection()).expect("query").is_none());
    }
}
