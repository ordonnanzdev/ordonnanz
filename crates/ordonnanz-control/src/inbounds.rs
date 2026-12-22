//! Inbound listeners: the rows a server opens.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Per-protocol inbound settings, stored as one JSON column.
///
/// Only the fields the application queries or the share-link encoder needs are typed;
/// `method` names the AEAD for Shadowsocks 2022 and is ignored by other protocols.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct InboundSettings {
    /// Shadowsocks 2022 method, for example `2022-blake3-aes-128-gcm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Optional TLS transport for a Trojan listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsSettings>,
}

/// TLS credentials and transport policy for a server listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum InboundTlsSettings {
    /// TLS using a configured DER certificate chain and its signing credential.
    Certificate {
        /// Credential-directory file names for the DER certificates, leaf first.
        certificate_chain: Vec<String>,
        /// Credential-directory file name for the private signing key.
        signing_key: String,
        /// Private signing key format.
        key_kind: InboundTlsKeyKind,
        /// Require X25519MLKEM768 before accepting application traffic.
        #[serde(default)]
        require_hybrid: bool,
    },
    /// REALITY listener with opaque fallback for unauthenticated connections.
    Reality {
        /// Credential-directory file name for the 32-byte X25519 private key.
        private_key: String,
        /// Accepted short IDs in hexadecimal.
        short_ids: Vec<String>,
        /// DNS names allowed in the client SNI extension.
        server_names: Vec<String>,
        /// Fallback socket address for unauthenticated input.
        fallback: String,
        /// Optional credential-directory file containing a 32-byte ML-DSA-65 seed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pqv_key: Option<String>,
        /// Require X25519MLKEM768 before accepting application traffic.
        #[serde(default)]
        require_hybrid: bool,
    },
}

/// File encoding of the server certificate's signing credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InboundTlsKeyKind {
    /// Raw 32-byte Ed25519 seed.
    Ed25519,
    /// P-256 private key in PKCS#8 DER format.
    EcdsaP256,
    /// Raw 32-byte ML-DSA-65 seed.
    MlDsa65,
}

/// One inbound row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    /// Row identifier.
    pub id: i64,
    /// Unique tag other rows reference.
    pub tag: String,
    /// Protocol, for example `vless`.
    pub protocol: String,
    /// Address to bind, when one is set.
    pub listen: Option<String>,
    /// Port to bind, when one is set.
    pub port: Option<u16>,
    /// Protocol-specific settings, when any were stored.
    pub settings: Option<InboundSettings>,
    /// Creation time, Unix seconds.
    pub created_at: i64,
}

/// Why an inbound operation failed.
#[derive(Debug, thiserror::Error)]
pub enum InboundError {
    /// The tag is already used.
    #[error("inbound `{0}` already exists")]
    DuplicateTag(String),
    /// The tag is empty.
    #[error("inbound tag must not be empty")]
    EmptyTag,
    /// The inbound does not exist.
    #[error("inbound `{0}` does not exist")]
    NotFound(String),
    /// The credential is not valid UTF-8.
    #[error("credential must be UTF-8 text")]
    InvalidSecret,
    /// The settings could not be encoded or decoded.
    #[error("invalid inbound settings: {0}")]
    InvalidSettings(String),
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Insert an inbound.
///
/// # Errors
///
/// Returns [`InboundError::EmptyTag`] or [`InboundError::DuplicateTag`].
pub fn create(
    connection: &Connection,
    tag: &str,
    protocol: &str,
    listen: Option<&str>,
    port: Option<u16>,
    settings: Option<&InboundSettings>,
    created_at: i64,
) -> Result<Inbound, InboundError> {
    let tag = tag.trim();
    if tag.is_empty() {
        return Err(InboundError::EmptyTag);
    }
    if protocol != "trojan" && settings.is_some_and(|settings| settings.tls.is_some()) {
        return Err(InboundError::InvalidSettings(
            "inbound TLS requires protocol trojan".into(),
        ));
    }
    let encoded = settings
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| InboundError::InvalidSettings(error.to_string()))?;

    let inserted = connection.execute(
        "INSERT INTO inbounds (tag, protocol, listen, port, settings, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![tag, protocol, listen, port, encoded, created_at],
    );
    match inserted {
        Ok(_) => {}
        Err(error) if crate::store::is_unique_violation(&error) => {
            return Err(InboundError::DuplicateTag(tag.to_string()));
        }
        Err(error) => return Err(error.into()),
    }

    get(connection, tag)?.ok_or_else(|| InboundError::NotFound(tag.to_string()))
}

/// Look an inbound up by tag.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn get(connection: &Connection, tag: &str) -> Result<Option<Inbound>, InboundError> {
    let inbound = connection
        .query_row(
            "SELECT id, tag, protocol, listen, port, settings, created_at
             FROM inbounds WHERE tag = ?1",
            [tag],
            row_to_inbound,
        )
        .optional()?;
    Ok(inbound)
}

/// Look an inbound up by row id.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn get_by_id(connection: &Connection, id: i64) -> Result<Option<Inbound>, InboundError> {
    let inbound = connection
        .query_row(
            "SELECT id, tag, protocol, listen, port, settings, created_at
             FROM inbounds WHERE id = ?1",
            [id],
            row_to_inbound,
        )
        .optional()?;
    Ok(inbound)
}

/// Every inbound, ordered by tag.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn list(connection: &Connection) -> Result<Vec<Inbound>, InboundError> {
    let mut statement = connection.prepare(
        "SELECT id, tag, protocol, listen, port, settings, created_at
             FROM inbounds ORDER BY tag",
    )?;
    let inbounds = statement
        .query_map([], row_to_inbound)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(inbounds)
}

/// Store the inbound's shared credential.
///
/// # Errors
///
/// Returns [`InboundError::NotFound`] when the tag does not exist.
pub fn set_credential(
    connection: &Connection,
    tag: &str,
    secret: &ordonnanz_core::Secret,
) -> Result<(), InboundError> {
    let encoded = std::str::from_utf8(secret.expose()).map_err(|_| InboundError::InvalidSecret)?;
    let updated = connection.execute(
        "UPDATE inbounds SET secret = ?2 WHERE tag = ?1",
        params![tag, encoded],
    )?;
    if updated == 0 {
        return Err(InboundError::NotFound(tag.to_string()));
    }
    Ok(())
}

/// The inbound's shared credential, if one is stored.
///
/// # Errors
///
/// Returns the SQLite error when the query fails.
pub fn credential(
    connection: &Connection,
    tag: &str,
) -> Result<Option<ordonnanz_core::Secret>, InboundError> {
    let secret: Option<String> = connection
        .query_row("SELECT secret FROM inbounds WHERE tag = ?1", [tag], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(secret.map(|secret| ordonnanz_core::Secret::new(secret.into_bytes())))
}

/// Delete an inbound and its clients.
///
/// # Errors
///
/// Returns [`InboundError::NotFound`] when no row was deleted.
pub fn delete(connection: &Connection, tag: &str) -> Result<(), InboundError> {
    let deleted = connection.execute("DELETE FROM inbounds WHERE tag = ?1", [tag])?;
    if deleted == 0 {
        return Err(InboundError::NotFound(tag.to_string()));
    }
    Ok(())
}

fn row_to_inbound(row: &rusqlite::Row<'_>) -> rusqlite::Result<Inbound> {
    let settings: Option<String> = row.get(5)?;
    let settings = settings
        .map(|json| {
            serde_json::from_str::<InboundSettings>(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    5,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    Ok(Inbound {
        id: row.get(0)?,
        tag: row.get(1)?,
        protocol: row.get(2)?,
        listen: row.get(3)?,
        port: row.get(4)?,
        settings,
        created_at: row.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[test]
    fn an_inbound_round_trips() {
        let database = Database::open_in_memory().expect("migrates");
        let inbound = create(
            database.connection(),
            "vless-in",
            "vless",
            Some("0.0.0.0"),
            Some(443),
            None,
            1,
        )
        .expect("creates");
        assert_eq!(inbound.tag, "vless-in");
        assert_eq!(inbound.port, Some(443));
        assert_eq!(list(database.connection()).expect("list").len(), 1);
    }

    #[test]
    fn duplicate_and_empty_tags_are_refused() {
        let database = Database::open_in_memory().expect("migrates");
        create(database.connection(), "in", "vless", None, None, None, 1).expect("first");
        assert!(matches!(
            create(database.connection(), "in", "trojan", None, None, None, 2),
            Err(InboundError::DuplicateTag(tag)) if tag == "in"
        ));
        assert!(matches!(
            create(database.connection(), "  ", "vless", None, None, None, 2),
            Err(InboundError::EmptyTag)
        ));
    }

    #[test]
    fn deleting_an_inbound_removes_its_clients() {
        let database = Database::open_in_memory().expect("migrates");
        let inbound =
            create(database.connection(), "in", "vless", None, None, None, 1).expect("creates");
        let secret = ordonnanz_core::Secret::new(b"s".to_vec());
        crate::clients::create(database.connection(), "a@example", inbound.id, &secret, 1)
            .expect("client");

        delete(database.connection(), "in").expect("deletes");
        assert!(
            crate::clients::get(database.connection(), "a@example")
                .expect("query")
                .is_none()
        );
        assert!(matches!(
            delete(database.connection(), "in"),
            Err(InboundError::NotFound(_))
        ));
    }
}
