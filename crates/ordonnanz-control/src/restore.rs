//! Restoring a verified backup over a stopped server's database.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::{Database, SCHEMA_VERSION, StoreError};

/// What a restore produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// The database that now holds the restored data.
    pub target: PathBuf,
    /// Schema version after migration.
    pub schema_version: i64,
    /// Where the previous database was moved, when there was one.
    pub replaced: Option<PathBuf>,
}

/// Verify `backup`, then replace `target` with it and migrate the result.
///
/// The previous database is moved aside rather than deleted, and the stale WAL sidecars are
/// removed: a leftover write-ahead log would be applied to the restored file and corrupt it.
///
/// # Errors
///
/// Returns [`StoreError::Backup`] when the backup is missing, fails its integrity check or is
/// newer than this build, or [`StoreError::Sqlite`] when the copy fails.
pub fn restore(backup: &Path, target: &Path) -> Result<RestoreReport, StoreError> {
    if !backup.exists() {
        return Err(StoreError::Backup {
            detail: format!("{} does not exist", backup.display()),
        });
    }

    let source = Connection::open(backup)?;
    let integrity: String = source.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(StoreError::Backup {
            detail: format!("{} failed integrity_check: {integrity}", backup.display()),
        });
    }
    let version: i64 = source
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if version > SCHEMA_VERSION {
        return Err(StoreError::TooNew { found: version });
    }
    drop(source);

    let replaced = if target.exists() {
        let aside = target.with_extension("replaced");
        let _ = std::fs::remove_file(&aside);
        std::fs::rename(target, &aside)?;
        Some(aside)
    } else {
        None
    };

    // Remove the sidecars of the database that was just moved aside.
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", target.display()));
        let _ = std::fs::remove_file(sidecar);
    }

    std::fs::copy(backup, target)?;

    let database = Database::open(target)?;
    Ok(RestoreReport {
        target: target.to_path_buf(),
        schema_version: database.schema_version()?,
        replaced,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{backup, clients, inbounds};

    #[test]
    fn a_restore_brings_back_the_backed_up_data() {
        let directory =
            std::env::temp_dir().join(format!("ordonnanz-restore-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let target = directory.join("control.db");
        let backup_path = directory.join("control.backup.db");
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&backup_path);

        let database = Database::open(&target).expect("open");
        inbounds::create(database.connection(), "in", "vless", None, None, None, 1)
            .expect("inbound");
        let secret = ordonnanz_core::Secret::new(b"s".to_vec());
        clients::create(database.connection(), "alice@example", 1, &secret, 1).expect("client");
        backup(&database, &backup_path).expect("backup");
        drop(database);

        // Change the live database after the backup: the restore must undo this.
        let database = Database::open(&target).expect("reopen");
        clients::create(database.connection(), "bob@example", 1, &secret, 2).expect("client");
        drop(database);

        let report = restore(&backup_path, &target).expect("restores");
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert!(
            report.replaced.is_some(),
            "the previous database is kept aside"
        );

        let database = Database::open(&target).expect("reopen restored");
        assert!(
            clients::get(database.connection(), "alice@example")
                .expect("query")
                .is_some()
        );
        assert!(
            clients::get(database.connection(), "bob@example")
                .expect("query")
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_corrupt_or_missing_backup_is_refused() {
        let directory =
            std::env::temp_dir().join(format!("ordonnanz-restore-bad-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let target = directory.join("control.db");
        let bad = directory.join("bad.db");
        std::fs::write(&bad, b"not a database").expect("write");

        assert!(matches!(
            restore(&directory.join("missing.db"), &target),
            Err(StoreError::Backup { .. })
        ));
        assert!(restore(&bad, &target).is_err());

        let _ = std::fs::remove_dir_all(&directory);
    }
}
