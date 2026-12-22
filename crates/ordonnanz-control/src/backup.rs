//! Verified backups: `VACUUM INTO` a destination, then check the copy's integrity.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::{Database, StoreError};

/// What a backup produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    /// Where the copy lives.
    pub path: PathBuf,
    /// `PRAGMA integrity_check` output, which must be `ok`.
    pub integrity: String,
}

/// Copy the database to `destination` and verify the copy.
///
/// # Errors
///
/// Returns [`StoreError::Backup`] when the destination already exists, the copy fails, or the
/// copy does not pass `PRAGMA integrity_check`.
pub fn backup(database: &Database, destination: &Path) -> Result<BackupReport, StoreError> {
    if destination.exists() {
        return Err(StoreError::Backup {
            detail: format!("{} already exists", destination.display()),
        });
    }
    database.connection().execute(
        "VACUUM INTO ?1",
        [destination.to_string_lossy().to_string()],
    )?;

    let copy = Connection::open(destination)?;
    let integrity: String = copy.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(StoreError::Backup {
            detail: format!("integrity check returned `{integrity}`"),
        });
    }

    Ok(BackupReport {
        path: destination.to_path_buf(),
        integrity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients;

    #[test]
    fn a_backup_contains_the_rows_and_passes_integrity() {
        let database = Database::open_in_memory().expect("migrates");
        database
            .connection()
            .execute(
                "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('in', 'vless', 0)",
                [],
            )
            .expect("inbound");
        let secret = ordonnanz_core::Secret::new(b"s".to_vec());
        clients::create(database.connection(), "alice@example", 1, &secret, 1).expect("client");

        let path = std::env::temp_dir().join(format!("ordonnanz-backup-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let report = backup(&database, &path).expect("backs up");
        assert_eq!(report.integrity, "ok");
        assert!(report.path.exists());

        let copy = Connection::open(&path).expect("opens the copy");
        let email: String = copy
            .query_row("SELECT email FROM clients", [], |row| row.get(0))
            .expect("reads the copy");
        assert_eq!(email, "alice@example");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_existing_destination_is_refused() {
        let database = Database::open_in_memory().expect("migrates");
        let path =
            std::env::temp_dir().join(format!("ordonnanz-backup-x-{}.db", std::process::id()));
        std::fs::write(&path, b"exists").expect("writes");
        assert!(matches!(
            backup(&database, &path),
            Err(StoreError::Backup { .. })
        ));
        let _ = std::fs::remove_file(&path);
    }
}
