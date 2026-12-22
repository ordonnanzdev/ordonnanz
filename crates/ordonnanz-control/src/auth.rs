//! API tokens: hashed at rest, scoped, revocable.

use ordonnanz_core::crypto::{HashAlgorithm, hash};
use rusqlite::{Connection, OptionalExtension, params};

/// What a token may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Read endpoints.
    Read,
    /// Mutating endpoints.
    Write,
}

impl Scope {
    /// The name stored in the database and shown in the CLI.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    /// Parse a scope name.
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

/// A stored token, without its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRecord {
    /// Row identifier.
    pub id: i64,
    /// Operator-provided name.
    pub name: String,
    /// Scopes this token holds.
    pub scopes: Vec<Scope>,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Last successful use, Unix seconds.
    pub last_used_at: Option<i64>,
}

impl TokenRecord {
    /// Whether the token holds a scope.
    pub fn allows(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Why a token operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// The name is already used.
    #[error("token `{0}` already exists")]
    DuplicateName(String),
    /// The token does not exist.
    #[error("token {0} does not exist")]
    NotFound(i64),
    /// The name is empty.
    #[error("token name must not be empty")]
    EmptyName,
    /// A scope name is not known.
    #[error("`{0}` is not a scope; use read or write")]
    UnknownScope(String),
    /// The system random source failed.
    #[error("the system random source failed")]
    NoRandom,
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Create a token and return its plaintext once.
///
/// # Errors
///
/// Returns [`AuthError`] for a duplicate name, an unknown scope, a random failure or SQLite.
pub fn create_token(
    connection: &Connection,
    name: &str,
    scopes: &[Scope],
    created_at: i64,
) -> Result<(TokenRecord, String), AuthError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(AuthError::EmptyName);
    }

    let mut secret_bytes = [0_u8; 32];
    getrandom::fill(&mut secret_bytes).map_err(|_| AuthError::NoRandom)?;
    let mut plaintext = String::with_capacity(64);
    for byte in secret_bytes {
        plaintext.push_str(&format!("{byte:02x}"));
    }
    let token_hash = hash_token(&plaintext);

    let scopes_text = scopes
        .iter()
        .map(|scope| scope.name())
        .collect::<Vec<_>>()
        .join(",");

    let inserted = connection.execute(
        "INSERT INTO api_tokens (name, token_hash, scopes, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![name, token_hash, scopes_text, created_at],
    );
    match inserted {
        Ok(_) => {}
        Err(error) if crate::store::is_unique_violation(&error) => {
            return Err(AuthError::DuplicateName(name.to_string()));
        }
        Err(error) => return Err(error.into()),
    }

    let record = list_tokens(connection)?
        .into_iter()
        .find(|record| record.name == name)
        .ok_or(AuthError::NotFound(0))?;
    Ok((record, plaintext))
}

/// Look a token up by its plaintext secret.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn authenticate(
    connection: &Connection,
    plaintext: &str,
) -> Result<Option<TokenRecord>, AuthError> {
    let record = connection
        .query_row(
            "SELECT id, name, scopes, created_at, last_used_at FROM api_tokens WHERE token_hash = ?1",
            [hash_token(plaintext)],
            row_to_record,
        )
        .optional()?;
    Ok(record)
}

/// Look up a token record by id.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn get_token(connection: &Connection, id: i64) -> Result<Option<TokenRecord>, AuthError> {
    let record = connection
        .query_row(
            "SELECT id, name, scopes, created_at, last_used_at FROM api_tokens WHERE id = ?1",
            [id],
            row_to_record,
        )
        .optional()?;
    Ok(record)
}

/// Record a successful use.
///
/// # Errors
///
/// Returns the SQLite error when the update fails.
pub fn touch(connection: &Connection, id: i64, at: i64) -> Result<(), AuthError> {
    connection.execute(
        "UPDATE api_tokens SET last_used_at = ?2 WHERE id = ?1",
        params![id, at],
    )?;
    Ok(())
}

/// Every token, ordered by name.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn list_tokens(connection: &Connection) -> Result<Vec<TokenRecord>, AuthError> {
    let mut statement = connection.prepare(
        "SELECT id, name, scopes, created_at, last_used_at FROM api_tokens ORDER BY name",
    )?;
    let tokens = statement
        .query_map([], row_to_record)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(tokens)
}

/// Revoke a token by id.
///
/// # Errors
///
/// Returns [`AuthError::NotFound`] when no row was deleted.
pub fn revoke_token(connection: &Connection, id: i64) -> Result<(), AuthError> {
    let deleted = connection.execute("DELETE FROM api_tokens WHERE id = ?1", [id])?;
    if deleted == 0 {
        return Err(AuthError::NotFound(id));
    }
    Ok(())
}

fn hash_token(plaintext: &str) -> String {
    let digest = hash(HashAlgorithm::Sha256, plaintext.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<TokenRecord> {
    let scopes: String = row.get(2)?;
    Ok(TokenRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        scopes: scopes
            .split(',')
            .filter_map(Scope::parse)
            .collect::<Vec<_>>(),
        created_at: row.get(3)?,
        last_used_at: row.get(4)?,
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
    fn a_token_is_hashed_at_rest_and_authenticates() {
        let database = database();
        let (record, plaintext) = create_token(
            database.connection(),
            "cli",
            &[Scope::Read, Scope::Write],
            1,
        )
        .expect("creates");
        assert_eq!(record.name, "cli");
        assert!(record.allows(Scope::Write));

        let stored_hash: String = database
            .connection()
            .query_row(
                "SELECT token_hash FROM api_tokens WHERE id = ?1",
                [record.id],
                |row| row.get(0),
            )
            .expect("query");
        assert_ne!(stored_hash, plaintext, "the secret is not stored in clear");

        let authenticated = authenticate(database.connection(), &plaintext)
            .expect("query")
            .expect("exists");
        assert_eq!(authenticated.id, record.id);
        assert!(
            authenticate(database.connection(), "wrong")
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn duplicate_names_and_unknown_scopes_are_refused() {
        let database = database();
        create_token(database.connection(), "cli", &[Scope::Read], 1).expect("first");
        assert!(matches!(
            create_token(database.connection(), "cli", &[Scope::Read], 2),
            Err(AuthError::DuplicateName(name)) if name == "cli"
        ));
        assert!(Scope::parse("admin").is_none());
    }

    #[test]
    fn revocation_removes_access() {
        let database = database();
        let (record, plaintext) =
            create_token(database.connection(), "cli", &[Scope::Read], 1).expect("creates");
        revoke_token(database.connection(), record.id).expect("revokes");
        assert!(
            authenticate(database.connection(), &plaintext)
                .expect("query")
                .is_none()
        );
        assert!(matches!(
            revoke_token(database.connection(), record.id),
            Err(AuthError::NotFound(_))
        ));
    }

    #[test]
    fn touch_records_use() {
        let database = database();
        let (record, _) =
            create_token(database.connection(), "cli", &[Scope::Read], 1).expect("creates");
        touch(database.connection(), record.id, 99).expect("touches");
        let tokens = list_tokens(database.connection()).expect("list");
        assert_eq!(tokens[0].last_used_at, Some(99));
    }
}
