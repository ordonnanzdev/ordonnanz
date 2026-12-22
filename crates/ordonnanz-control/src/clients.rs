//! Typed clients: the rows a server authenticates against.
//!
//! A client's secret is a protocol credential (a UUID, a password, a WireGuard key), so it
//! must be recoverable rather than hashed. It lives in [`Secret`], which redacts itself in
//! `Debug` and wipes on drop, and it is never returned by the HTTP API.

use ordonnanz_core::Secret;
use rusqlite::{Connection, OptionalExtension, params};

/// One client row.
pub struct Client {
    /// Row identifier.
    pub id: i64,
    /// Unique email, also the panel reference.
    pub email: String,
    /// Inbound the client belongs to.
    pub inbound_id: i64,
    /// Unguessable subscription identifier; this is the capability in `/sub/{sub_id}`.
    pub sub_id: String,
    /// Protocol credential.
    pub secret: Secret,
    /// Whether the client may connect.
    pub enabled: bool,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Traffic allowance in bytes; `0` means unlimited.
    pub total_bytes: u64,
    /// Traffic recorded so far, in bytes.
    pub used_bytes: u64,
    /// Expiry time, Unix seconds; `None` never expires.
    pub expires_at: Option<i64>,
    /// Maximum distinct source addresses active at once; `None` means unlimited.
    pub ip_limit: Option<u32>,
}

/// A client's limits and usage, as the engine needs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientLimits {
    /// Traffic allowance in bytes; `0` means unlimited.
    pub total_bytes: u64,
    /// Traffic recorded before this process started.
    pub used_bytes: u64,
    /// Expiry time, Unix seconds.
    pub expires_at: Option<i64>,
    /// Maximum distinct source addresses active at once; `0` means unlimited.
    pub ip_limit: u32,
}

impl Client {
    /// Whether the expiry time has passed.
    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|expires_at| now >= expires_at)
    }

    /// Whether the traffic allowance has been consumed.
    pub fn quota_exhausted(&self) -> bool {
        self.total_bytes > 0 && self.used_bytes >= self.total_bytes
    }

    /// Whether the client may connect at a given time.
    pub fn is_usable(&self, now: i64) -> bool {
        self.enabled && !self.is_expired(now) && !self.quota_exhausted()
    }

    /// The limits to hand to the engine.
    pub fn limits(&self) -> ClientLimits {
        ClientLimits {
            total_bytes: self.total_bytes,
            used_bytes: self.used_bytes,
            expires_at: self.expires_at,
            ip_limit: self.ip_limit.unwrap_or(0),
        }
    }
}

/// Why a client operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The email is already taken.
    #[error("client `{0}` already exists")]
    DuplicateEmail(String),
    /// The inbound does not exist.
    #[error("inbound {0} does not exist")]
    UnknownInbound(i64),
    /// The client does not exist.
    #[error("client `{0}` does not exist")]
    NotFound(String),
    /// The email is empty.
    #[error("email must not be empty")]
    EmptyEmail,

    /// The secret is not valid UTF-8, which the text column requires.
    #[error("secret is not valid UTF-8")]
    InvalidSecret,
    /// The system random source failed.
    #[error("the system random source failed")]
    NoRandom,
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Generate a 128-bit hex credential from the operating system's random source.
///
/// # Errors
///
/// Returns [`ClientError::NoRandom`] when the system source is unavailable; a server must not
/// fall back to a weak secret.
pub fn generate_secret() -> Result<Secret, ClientError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ClientError::NoRandom)?;
    let mut hex = String::with_capacity(32);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(Secret::new(hex.into_bytes()))
}

/// Insert a client.
///
/// # Errors
///
/// Returns [`ClientError::EmptyEmail`], [`ClientError::UnknownInbound`],
/// [`ClientError::DuplicateEmail`] or [`ClientError::InvalidSecret`].
pub fn create(
    connection: &Connection,
    email: &str,
    inbound_id: i64,
    secret: &Secret,
    created_at: i64,
) -> Result<Client, ClientError> {
    let email = email.trim();
    if email.is_empty() {
        return Err(ClientError::EmptyEmail);
    }
    let encoded = std::str::from_utf8(secret.expose()).map_err(|_| ClientError::InvalidSecret)?;

    let inbound_exists: i64 = connection.query_row(
        "SELECT COUNT(*) FROM inbounds WHERE id = ?1",
        [inbound_id],
        |row| row.get(0),
    )?;
    if inbound_exists == 0 {
        return Err(ClientError::UnknownInbound(inbound_id));
    }

    let inserted = connection.execute(
        "INSERT INTO clients (email, inbound_id, secret, enabled, created_at, sub_id)
         VALUES (?1, ?2, ?3, 1, ?4, lower(hex(randomblob(16))))",
        params![email, inbound_id, encoded, created_at],
    );
    match inserted {
        Ok(_) => {}
        Err(error) if crate::store::is_unique_violation(&error) => {
            return Err(ClientError::DuplicateEmail(email.to_string()));
        }
        Err(error) => return Err(error.into()),
    }

    get(connection, email)?.ok_or_else(|| ClientError::NotFound(email.to_string()))
}

/// Look a client up by email.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn get(connection: &Connection, email: &str) -> Result<Option<Client>, ClientError> {
    let client = connection
        .query_row(
            "SELECT id, email, inbound_id, secret, enabled, created_at, sub_id,
                    total_bytes, used_bytes, expires_at, ip_limit
             FROM clients WHERE email = ?1",
            [email],
            row_to_client,
        )
        .optional()?;
    Ok(client)
}

/// Look a client up by its subscription identifier.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn by_subscription(
    connection: &Connection,
    sub_id: &str,
) -> Result<Option<Client>, ClientError> {
    let client = connection
        .query_row(
            "SELECT id, email, inbound_id, secret, enabled, created_at, sub_id,
                    total_bytes, used_bytes, expires_at, ip_limit
             FROM clients WHERE sub_id = ?1",
            [sub_id],
            row_to_client,
        )
        .optional()?;
    Ok(client)
}

/// Every enabled client's secret for one inbound, for the engine's credential set.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn enabled_secrets(
    connection: &Connection,
    inbound_id: i64,
) -> Result<Vec<Secret>, ClientError> {
    let mut statement = connection
        .prepare("SELECT secret FROM clients WHERE inbound_id = ?1 AND enabled = 1 ORDER BY id")?;
    let secrets = statement
        .query_map([inbound_id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(secrets
        .into_iter()
        .map(|secret| Secret::new(secret.into_bytes()))
        .collect())
}

/// Every enabled client's email and secret for one inbound, for the engine's attributed
/// credentials.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn enabled_credentials(
    connection: &Connection,
    inbound_id: i64,
) -> Result<Vec<(String, Secret, ClientLimits)>, ClientError> {
    let mut statement = connection.prepare(
        "SELECT email, secret, total_bytes, used_bytes, expires_at, ip_limit
         FROM clients WHERE inbound_id = ?1 AND enabled = 1 ORDER BY id",
    )?;
    let rows = statement
        .query_map([inbound_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<i64>>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .into_iter()
        .map(
            |(email, secret, total_bytes, used_bytes, expires_at, ip_limit)| {
                (
                    email,
                    Secret::new(secret.into_bytes()),
                    ClientLimits {
                        total_bytes: u64::try_from(total_bytes).unwrap_or(0),
                        used_bytes: u64::try_from(used_bytes).unwrap_or(0),
                        expires_at,
                        ip_limit: ip_limit
                            .and_then(|value| u32::try_from(value).ok())
                            .unwrap_or(0),
                    },
                )
            },
        )
        .collect())
}

/// List clients, optionally for one inbound, ordered by email.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn list(connection: &Connection, inbound_id: Option<i64>) -> Result<Vec<Client>, ClientError> {
    let mut statement = match inbound_id {
        Some(_) => connection.prepare(
            "SELECT id, email, inbound_id, secret, enabled, created_at, sub_id,
                    total_bytes, used_bytes, expires_at, ip_limit
             FROM clients WHERE inbound_id = ?1 ORDER BY email",
        )?,
        None => connection.prepare(
            "SELECT id, email, inbound_id, secret, enabled, created_at, sub_id,
                    total_bytes, used_bytes, expires_at, ip_limit
             FROM clients ORDER BY email",
        )?,
    };

    let clients = match inbound_id {
        Some(inbound_id) => statement
            .query_map([inbound_id], row_to_client)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
        None => statement
            .query_map([], row_to_client)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    };
    Ok(clients)
}

/// Enable or disable a client.
///
/// # Errors
///
/// Returns [`ClientError::NotFound`] when no row was updated.
pub fn set_enabled(connection: &Connection, email: &str, enabled: bool) -> Result<(), ClientError> {
    let updated = connection.execute(
        "UPDATE clients SET enabled = ?2 WHERE email = ?1",
        params![email, enabled],
    )?;
    if updated == 0 {
        return Err(ClientError::NotFound(email.to_string()));
    }
    Ok(())
}

/// Replace a client's traffic allowance and expiry.
///
/// # Errors
///
/// Returns [`ClientError::NotFound`] when the client does not exist.
pub fn set_limits(
    connection: &Connection,
    email: &str,
    total_bytes: u64,
    expires_at: Option<i64>,
    ip_limit: Option<u32>,
) -> Result<(), ClientError> {
    let total_bytes = i64::try_from(total_bytes).unwrap_or(i64::MAX);
    let ip_limit = ip_limit.map(i64::from).filter(|limit| *limit > 0);
    let updated = connection.execute(
        "UPDATE clients SET total_bytes = ?2, expires_at = ?3, ip_limit = ?4 WHERE email = ?1",
        params![email, total_bytes, expires_at, ip_limit],
    )?;
    if updated == 0 {
        return Err(ClientError::NotFound(email.to_string()));
    }
    Ok(())
}

/// Add recorded traffic to a client's usage.
///
/// # Errors
///
/// Returns [`ClientError::NotFound`] when the client does not exist.
pub fn add_usage(connection: &Connection, email: &str, bytes: u64) -> Result<(), ClientError> {
    let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
    let updated = connection.execute(
        "UPDATE clients SET used_bytes = used_bytes + ?2 WHERE email = ?1",
        params![email, bytes],
    )?;
    if updated == 0 {
        return Err(ClientError::NotFound(email.to_string()));
    }
    Ok(())
}

/// Replace a client's protocol credential with a fresh random secret.
///
/// The subscription identifier is kept so the client can refresh its configuration and
/// receive the new credential. The secret is never returned by the API.
///
/// # Errors
///
/// Returns [`ClientError::NotFound`] when the client does not exist, or
/// [`ClientError::NoRandom`] when the random source fails.
pub fn rotate_secret(connection: &Connection, email: &str) -> Result<Client, ClientError> {
    let secret = generate_secret()?;
    let encoded = std::str::from_utf8(secret.expose()).map_err(|_| ClientError::InvalidSecret)?;
    let updated = connection.execute(
        "UPDATE clients SET secret = ?2 WHERE email = ?1",
        params![email, encoded],
    )?;
    if updated == 0 {
        return Err(ClientError::NotFound(email.to_string()));
    }
    get(connection, email)?.ok_or_else(|| ClientError::NotFound(email.to_string()))
}

/// Delete a client.
///
/// # Errors
///
/// Returns [`ClientError::NotFound`] when no row was deleted.
pub fn delete(connection: &Connection, email: &str) -> Result<(), ClientError> {
    let deleted = connection.execute("DELETE FROM clients WHERE email = ?1", [email])?;
    if deleted == 0 {
        return Err(ClientError::NotFound(email.to_string()));
    }
    Ok(())
}

fn row_to_client(row: &rusqlite::Row<'_>) -> rusqlite::Result<Client> {
    let secret: String = row.get(3)?;
    Ok(Client {
        id: row.get(0)?,
        email: row.get(1)?,
        inbound_id: row.get(2)?,
        secret: Secret::new(secret.into_bytes()),
        enabled: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        sub_id: row.get(6)?,
        total_bytes: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
        used_bytes: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
        expires_at: row.get(9)?,
        ip_limit: row
            .get::<_, Option<i64>>(10)?
            .and_then(|value| u32::try_from(value).ok())
            .filter(|limit| *limit > 0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn database_with_inbound() -> Database {
        let database = Database::open_in_memory().expect("migrates");
        database
            .connection()
            .execute(
                "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('in', 'vless', 0)",
                [],
            )
            .expect("inbound");
        database
    }

    #[test]
    fn a_client_round_trips_with_its_secret() {
        let database = database_with_inbound();
        let secret = Secret::new(b"0123456789abcdef".to_vec());
        let client =
            create(database.connection(), "alice@example", 1, &secret, 10).expect("creates");
        assert_eq!(client.email, "alice@example");
        assert_eq!(client.secret.expose(), b"0123456789abcdef");
        assert!(client.enabled);

        let loaded = get(database.connection(), "alice@example")
            .expect("query")
            .expect("exists");
        assert_eq!(loaded.secret.expose(), b"0123456789abcdef");
        assert_eq!(loaded.sub_id.len(), 32, "a 128-bit hex subscription id");
        assert!(loaded.sub_id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn limits_and_usage_round_trip_and_decide_usability() {
        let database = database_with_inbound();
        let secret = Secret::new(b"s".to_vec());
        create(database.connection(), "a@example", 1, &secret, 1).expect("client");
        set_limits(database.connection(), "a@example", 100, Some(50), Some(2)).expect("limits");
        add_usage(database.connection(), "a@example", 40).expect("usage");

        let client = get(database.connection(), "a@example")
            .expect("query")
            .expect("exists");
        assert_eq!(client.total_bytes, 100);
        assert_eq!(client.used_bytes, 40);
        assert_eq!(client.expires_at, Some(50));
        assert_eq!(client.ip_limit, Some(2));
        assert_eq!(client.limits().ip_limit, 2);
        assert!(client.is_usable(49));
        assert!(!client.is_usable(50), "expiry is inclusive");
        assert!(!client.is_expired(49));

        add_usage(database.connection(), "a@example", 60).expect("usage");
        let client = get(database.connection(), "a@example")
            .expect("query")
            .expect("exists");
        assert!(client.quota_exhausted());
        assert!(!client.is_usable(0));

        set_limits(database.connection(), "a@example", 0, None, None).expect("unlimited");
        let client = get(database.connection(), "a@example")
            .expect("query")
            .expect("exists");
        assert!(client.is_usable(10_000), "0 bytes means unlimited");
        assert!(matches!(
            set_limits(database.connection(), "missing", 1, None, None),
            Err(ClientError::NotFound(_))
        ));
        assert!(matches!(
            add_usage(database.connection(), "missing", 1),
            Err(ClientError::NotFound(_))
        ));
    }

    #[test]
    fn each_client_gets_a_distinct_subscription_id() {
        let database = database_with_inbound();
        let secret = Secret::new(b"s".to_vec());
        let first = create(database.connection(), "a@example", 1, &secret, 1).expect("first");
        let second = create(database.connection(), "b@example", 1, &secret, 2).expect("second");
        assert_ne!(first.sub_id, second.sub_id);

        let found = by_subscription(database.connection(), &first.sub_id)
            .expect("query")
            .expect("exists");
        assert_eq!(found.email, "a@example");
        assert!(
            by_subscription(database.connection(), "missing")
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn a_duplicate_email_is_refused() {
        let database = database_with_inbound();
        let secret = Secret::new(b"s".to_vec());
        create(database.connection(), "a@example", 1, &secret, 0).expect("first");
        assert!(matches!(
            create(database.connection(), "a@example", 1, &secret, 0),
            Err(ClientError::DuplicateEmail(email)) if email == "a@example"
        ));
    }

    #[test]
    fn an_unknown_inbound_is_named() {
        let database = database_with_inbound();
        let secret = Secret::new(b"s".to_vec());
        assert!(matches!(
            create(database.connection(), "a@example", 9, &secret, 0),
            Err(ClientError::UnknownInbound(9))
        ));
    }

    #[test]
    fn listing_filtering_and_toggling_work() {
        let database = database_with_inbound();
        let secret = Secret::new(b"s".to_vec());
        create(database.connection(), "a@example", 1, &secret, 0).expect("a");
        create(database.connection(), "b@example", 1, &secret, 0).expect("b");

        let all = list(database.connection(), None).expect("list");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].email, "a@example");

        set_enabled(database.connection(), "a@example", false).expect("disables");
        let loaded = get(database.connection(), "a@example")
            .expect("query")
            .expect("exists");
        assert!(!loaded.enabled);

        delete(database.connection(), "b@example").expect("deletes");
        assert_eq!(list(database.connection(), None).expect("list").len(), 1);
    }

    #[test]
    fn a_debug_of_a_client_does_not_print_the_secret() {
        let secret = Secret::new(b"super-secret".to_vec());
        let printed = format!("{secret:?}");
        assert!(!printed.contains("super-secret"));
    }

    #[test]
    fn generated_secrets_are_hex_and_distinct() {
        let first = generate_secret().expect("random");
        let second = generate_secret().expect("random");
        assert_ne!(first.expose(), second.expose());
        assert!(first.expose().iter().all(u8::is_ascii_hexdigit));
        assert_eq!(first.len(), 32);
    }
    #[test]
    fn rotating_a_secret_replaces_it_and_keeps_the_subscription_id() {
        let database = database_with_inbound();
        let secret = Secret::new(b"old-secret".to_vec());
        let client = create(database.connection(), "a@example", 1, &secret, 1).expect("client");
        let rotated = rotate_secret(database.connection(), "a@example").expect("rotates");
        assert_eq!(rotated.email, "a@example");
        assert_eq!(rotated.sub_id, client.sub_id);
        assert_ne!(rotated.secret.expose(), b"old-secret");
        assert_eq!(rotated.secret.expose().len(), 32, "128-bit hex secret");
        let loaded = get(database.connection(), "a@example")
            .expect("query")
            .expect("exists");
        assert_eq!(loaded.secret.expose(), rotated.secret.expose());
        assert!(matches!(
            rotate_secret(database.connection(), "missing"),
            Err(ClientError::NotFound(_))
        ));
    }
}
