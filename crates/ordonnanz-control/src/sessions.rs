//! Login sessions backed by hashed secrets, expiry and per-session CSRF tokens.
//!
//! The cookie secret is a random 256-bit value stored only as a SHA-256 hash; the CSRF token
//! is a separate random 128-bit value returned at login and required in the `X-CSRF-Token`
//! header on cookie-authenticated mutations. Expired or revoked sessions never authenticate,
//! and deleting a token removes its sessions through the foreign key.

use ordonnanz_core::crypto::{HashAlgorithm, hash};
use rusqlite::{Connection, OptionalExtension, params};

use crate::auth::{AuthError, TokenRecord};

/// Default session lifetime in seconds (12 hours).
pub const SESSION_TTL_SECONDS: i64 = 12 * 60 * 60;
/// "Remember me" session lifetime in seconds (30 days).
pub const REMEMBER_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;

/// A stored login session, without its cookie secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Row identifier.
    pub id: i64,
    /// Token whose scopes this session carries.
    pub token_id: i64,
    /// Per-session CSRF token.
    pub csrf_token: String,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Expiry time, Unix seconds.
    pub expires_at: i64,
    /// Last successful use, Unix seconds.
    pub last_used_at: Option<i64>,
}

/// Why a session operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The system random source failed.
    #[error("the system random source failed")]
    NoRandom,
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(String),
}

impl From<rusqlite::Error> for SessionError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

impl From<AuthError> for SessionError {
    fn from(error: AuthError) -> Self {
        Self::Sqlite(error.to_string())
    }
}

fn random_hex(bytes: usize) -> Result<String, SessionError> {
    let mut buffer = vec![0_u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| SessionError::NoRandom)?;
    let mut hex = String::with_capacity(bytes * 2);
    for byte in buffer {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

fn hash_session(secret: &str) -> String {
    let digest = hash(HashAlgorithm::Sha256, secret.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Create a new session for `token`, returning the record, cookie secret and CSRF token.
///
/// # Errors
///
/// Returns [`SessionError`] when randomness or SQLite fails.
pub fn create(
    connection: &Connection,
    token: &TokenRecord,
    ttl_seconds: i64,
    now: i64,
) -> Result<(Session, String), SessionError> {
    let secret = random_hex(32)?;
    let csrf_token = random_hex(16)?;
    let expires_at = now.saturating_add(ttl_seconds.max(1));
    connection.execute(
        "INSERT INTO sessions (session_hash, token_id, csrf_token, created_at, expires_at, last_used_at)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        params![hash_session(&secret), token.id, csrf_token, now, expires_at],
    )?;
    let id = connection.last_insert_rowid();
    Ok((
        Session {
            id,
            token_id: token.id,
            csrf_token,
            created_at: now,
            expires_at,
            last_used_at: None,
        },
        secret,
    ))
}

/// Authenticate a cookie secret, returning the live session and its token record.
///
/// Expired rows are removed instead of being returned.
///
/// # Errors
///
/// Returns [`SessionError`] when SQLite fails.
pub fn authenticate(
    connection: &Connection,
    secret: &str,
    now: i64,
) -> Result<Option<(Session, TokenRecord)>, SessionError> {
    let session_hash = hash_session(secret);
    let row: Option<(i64, i64, String, i64, i64, Option<i64>)> = connection
        .query_row(
            "SELECT id, token_id, csrf_token, created_at, expires_at, last_used_at
             FROM sessions WHERE session_hash = ?1",
            [&session_hash],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((id, token_id, csrf_token, created_at, expires_at, _last_used_at)) = row else {
        return Ok(None);
    };
    if expires_at <= now {
        connection.execute("DELETE FROM sessions WHERE id = ?1", [id])?;
        return Ok(None);
    }
    let Some(token) = crate::auth::get_token(connection, token_id)? else {
        connection.execute("DELETE FROM sessions WHERE id = ?1", [id])?;
        return Ok(None);
    };
    connection.execute(
        "UPDATE sessions SET last_used_at = ?2 WHERE id = ?1",
        params![id, now],
    )?;
    Ok(Some((
        Session {
            id,
            token_id,
            csrf_token,
            created_at,
            expires_at,
            last_used_at: Some(now),
        },
        token,
    )))
}

/// Revoke one session by id; revoking an unknown session is a no-op.
///
/// # Errors
///
/// Returns [`SessionError`] when SQLite fails.
pub fn revoke(connection: &Connection, id: i64) -> Result<(), SessionError> {
    connection.execute("DELETE FROM sessions WHERE id = ?1", [id])?;
    Ok(())
}

/// Count active sessions for a token, after pruning expired rows.
///
/// # Errors
///
/// Returns [`SessionError`] when SQLite fails.
pub fn active_count(connection: &Connection, token_id: i64, now: i64) -> Result<u64, SessionError> {
    connection.execute(
        "DELETE FROM sessions WHERE token_id = ?1 AND expires_at <= ?2",
        params![token_id, now],
    )?;
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sessions WHERE token_id = ?1",
        [token_id],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// Pure cookie-header parsing: return the value of the named cookie.
pub fn cookie_value(header: &str, name: &str) -> Option<String> {
    for pair in header.split(';') {
        let pair = pair.trim();
        if let Some((key, value)) = pair.split_once('=')
            && key.trim() == name
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[test]
    fn sessions_are_hashed_expire_and_can_be_revoked() {
        let database = Database::open_in_memory().expect("migrates");
        let (token, _) =
            crate::auth::create_token(database.connection(), "cli", &[crate::Scope::Read], 1)
                .expect("token");
        let (session, secret) =
            create(database.connection(), &token, SESSION_TTL_SECONDS, 100).expect("session");
        assert_ne!(secret, session.csrf_token);
        assert_eq!(secret.len(), 64);
        let stored: String = database
            .connection()
            .query_row(
                "SELECT session_hash FROM sessions WHERE id = ?1",
                [session.id],
                |row| row.get(0),
            )
            .expect("stored");
        assert_ne!(stored, secret);
        assert_eq!(stored, hash_session(&secret));

        let (authenticated, record) = authenticate(database.connection(), &secret, 101)
            .expect("query")
            .expect("valid");
        assert_eq!(authenticated.id, session.id);
        assert_eq!(record.id, token.id);
        assert_eq!(authenticated.last_used_at, Some(101));
        assert!(
            authenticate(database.connection(), &secret, session.expires_at)
                .expect("query")
                .is_none()
        );
        assert_eq!(
            active_count(database.connection(), token.id, 101).expect("count"),
            0
        );

        let (second, second_secret) =
            create(database.connection(), &token, SESSION_TTL_SECONDS, 200).expect("session");
        assert_ne!(second_secret, secret, "login secrets are always fresh");
        revoke(database.connection(), second.id).expect("revokes");
        assert!(
            authenticate(database.connection(), &second_secret, 201)
                .expect("query")
                .is_none()
        );
        assert_eq!(
            cookie_value("a=1; ordonnanz_session=abc123; b=2", "ordonnanz_session").as_deref(),
            Some("abc123")
        );
    }
}
