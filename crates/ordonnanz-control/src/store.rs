//! The control-plane store: bundled SQLite with a small forward/backward migration runner.
//!
//! One database file holds inbounds, clients, configuration generations and the audit log.
//! Migrations are ordered steps with an `up` and a `down` statement, recorded in
//! `schema_migrations`, so a release can be rolled back and a fixture can prove both
//! directions.
//!
//! Invariants: foreign keys are enforced on every connection, a client email is unique, and
//! at most one generation is current at a time.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

/// The schema version this build migrates to.
pub const SCHEMA_VERSION: i64 = 11;

/// Why the store refused an operation.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A migration step would not run.
    #[error("migration to version {version} failed: {source}")]
    Migration {
        /// Target version.
        version: i64,
        /// Underlying error.
        source: rusqlite::Error,
    },
    /// The database is newer than this build understands.
    #[error("database schema version {found} is newer than {SCHEMA_VERSION}")]
    TooNew {
        /// Version found in the file.
        found: i64,
    },
    /// A backup could not be taken or failed its integrity check.
    #[error("backup failed: {detail}")]
    Backup {
        /// What went wrong.
        detail: String,
    },
    /// A file operation failed.
    #[error("file operation failed: {0}")]
    Io(#[from] std::io::Error),
}

struct Migration {
    version: i64,
    up: &'static str,
    down: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        up: "
        CREATE TABLE inbounds (
            id         INTEGER PRIMARY KEY,
            tag        TEXT NOT NULL UNIQUE,
            protocol   TEXT NOT NULL,
            listen     TEXT,
            port       INTEGER,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE clients (
            id         INTEGER PRIMARY KEY,
            email      TEXT NOT NULL UNIQUE,
            inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
            secret     TEXT NOT NULL,
            enabled    INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE generations (
            id         INTEGER PRIMARY KEY,
            created_at INTEGER NOT NULL,
            document   TEXT NOT NULL,
            current    INTEGER NOT NULL DEFAULT 0
        );
        CREATE UNIQUE INDEX one_current_generation ON generations(current) WHERE current = 1;
        CREATE TABLE audit (
            id     INTEGER PRIMARY KEY,
            at     INTEGER NOT NULL,
            actor  TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL
        );
        CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
        BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
        BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
    ",
        down: "
        DROP TABLE audit;
        DROP INDEX one_current_generation;
        DROP TABLE generations;
        DROP TABLE clients;
        DROP TABLE inbounds;
    ",
    },
    Migration {
        version: 2,
        up: "
        CREATE TABLE api_tokens (
            id           INTEGER PRIMARY KEY,
            name         TEXT NOT NULL UNIQUE,
            token_hash   TEXT NOT NULL UNIQUE,
            scopes       TEXT NOT NULL,
            created_at   INTEGER NOT NULL,
            last_used_at INTEGER
        );
    ",
        down: "
        DROP TABLE api_tokens;
    ",
    },
    Migration {
        version: 3,
        up: "
        ALTER TABLE inbounds ADD COLUMN secret TEXT;
    ",
        down: "
        ALTER TABLE inbounds DROP COLUMN secret;
    ",
    },
    Migration {
        version: 5,
        up: "
        ALTER TABLE clients ADD COLUMN total_bytes INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE clients ADD COLUMN used_bytes INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE clients ADD COLUMN expires_at INTEGER;
    ",
        down: "
        ALTER TABLE clients DROP COLUMN total_bytes;
        ALTER TABLE clients DROP COLUMN used_bytes;
        ALTER TABLE clients DROP COLUMN expires_at;
    ",
    },
    Migration {
        version: 6,
        up: "
        CREATE TABLE schema_meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE country (
            iso  TEXT PRIMARY KEY,
            name TEXT NOT NULL
        );
        CREATE TABLE network (
            asn         INTEGER PRIMARY KEY,
            org         TEXT NOT NULL,
            country_iso TEXT REFERENCES country(iso),
            source_url  TEXT NOT NULL
        );
        CREATE TABLE resolver (
            id          TEXT PRIMARY KEY,
            role        TEXT NOT NULL CHECK (role IN ('isp','national','global','private')),
            operator    TEXT NOT NULL,
            country_iso TEXT REFERENCES country(iso),
            asn         INTEGER REFERENCES network(asn),
            source_url  TEXT NOT NULL CHECK (source_url LIKE 'https://%'),
            observed_at TEXT NOT NULL,
            confidence  TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
            coverage    TEXT NOT NULL CHECK (coverage IN ('L0','L1','L2','L3')),
            revoked_at  TEXT,
            notes       TEXT
        );
        CREATE TABLE endpoint (
            resolver_id TEXT NOT NULL REFERENCES resolver(id) ON DELETE CASCADE,
            ip          TEXT NOT NULL,
            family      INTEGER NOT NULL CHECK (family IN (4,6)),
            proto       TEXT NOT NULL CHECK (proto IN ('udp53','tcp53','dot','doh','doq')),
            port        INTEGER NOT NULL,
            sni         TEXT,
            http_path   TEXT,
            PRIMARY KEY (resolver_id, ip, proto, port)
        );
        CREATE TABLE probe (
            id              INTEGER PRIMARY KEY,
            ip              TEXT NOT NULL,
            proto           TEXT NOT NULL,
            at              TEXT NOT NULL,
            rtt_median_ms   REAL,
            rtt_p95_ms      REAL,
            loss_pct        REAL,
            consistent      INTEGER,
            dnssec_ad       INTEGER,
            dnssec_bogus_ok INTEGER,
            ecs             TEXT CHECK (ecs IN ('none','stripped','forwarded','unknown')),
            identity        TEXT,
            ok              INTEGER NOT NULL
        );
        CREATE INDEX probe_recent ON probe(ip, proto, at DESC);
        CREATE TABLE score (
            ip          TEXT NOT NULL,
            proto       TEXT NOT NULL,
            country_iso TEXT,
            value       REAL NOT NULL,
            updated_at  TEXT NOT NULL,
            streak_ok   INTEGER NOT NULL DEFAULT 0,
            streak_bad  INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (ip, proto, country_iso)
        );
        CREATE TABLE policy (
            id                INTEGER PRIMARY KEY,
            matcher           TEXT NOT NULL,
            mode              TEXT NOT NULL CHECK (mode IN ('tunnel','direct','block')),
            resolver_override TEXT REFERENCES resolver(id),
            exit_country      TEXT REFERENCES country(iso),
            epoch             INTEGER NOT NULL,
            updated_at        TEXT NOT NULL
        );
        CREATE TABLE local_observation (
            ip      TEXT NOT NULL,
            asn     INTEGER,
            proto   TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            source  TEXT NOT NULL CHECK (source IN ('dhcp6','rdnss','dhcpv6','ptr','local','probe')),
            PRIMARY KEY (ip, proto, seen_at)
        );
    ",
        down: "
        DROP TABLE local_observation;
        DROP TABLE policy;
        DROP TABLE score;
        DROP INDEX probe_recent;
        DROP TABLE probe;
        DROP TABLE endpoint;
        DROP TABLE resolver;
        DROP TABLE network;
        DROP TABLE country;
        DROP TABLE schema_meta;
    ",
    },
    Migration {
        version: 4,
        up: "
        ALTER TABLE clients ADD COLUMN sub_id TEXT;
        UPDATE clients SET sub_id = lower(hex(randomblob(16))) WHERE sub_id IS NULL;
        CREATE UNIQUE INDEX clients_sub_id ON clients (sub_id);
        ALTER TABLE inbounds ADD COLUMN settings TEXT;
    ",
        down: "
        DROP INDEX clients_sub_id;
        ALTER TABLE clients DROP COLUMN sub_id;
        ALTER TABLE inbounds DROP COLUMN settings;
    ",
    },
    Migration {
        version: 7,
        up: "
        ALTER TABLE clients ADD COLUMN ip_limit INTEGER;
    ",
        down: "
        ALTER TABLE clients DROP COLUMN ip_limit;
    ",
    },
    Migration {
        version: 11,
        up: "
        CREATE TABLE server_policy (
            id         INTEGER PRIMARY KEY CHECK (id = 1),
            document   TEXT NOT NULL,
            generation INTEGER NOT NULL CHECK (generation >= 1),
            updated_at INTEGER NOT NULL
        );
    ",
        down: "
        DROP TABLE server_policy;
    ",
    },
    Migration {
        version: 10,
        up: "
        CREATE TABLE kb_record (
            id           TEXT PRIMARY KEY,
            kind         TEXT NOT NULL,
            claim        TEXT NOT NULL,
            mechanism    TEXT NOT NULL,
            conditions   TEXT NOT NULL,
            confidence   TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
            source_url   TEXT NOT NULL,
            retrieved_at TEXT NOT NULL,
            observed_at  TEXT,
            supersedes   TEXT REFERENCES kb_record(id)
        );
        CREATE VIRTUAL TABLE kb_search USING fts5(claim, mechanism, content='kb_record', content_rowid='rowid');
        CREATE TRIGGER kb_record_ai AFTER INSERT ON kb_record BEGIN
            INSERT INTO kb_search(rowid, claim, mechanism) VALUES (new.rowid, new.claim, new.mechanism);
        END;
        CREATE TRIGGER kb_record_ad AFTER DELETE ON kb_record BEGIN
            INSERT INTO kb_search(kb_search, rowid, claim, mechanism) VALUES ('delete', old.rowid, old.claim, old.mechanism);
        END;
        CREATE TRIGGER kb_record_au AFTER UPDATE ON kb_record BEGIN
            INSERT INTO kb_search(kb_search, rowid, claim, mechanism) VALUES ('delete', old.rowid, old.claim, old.mechanism);
            INSERT INTO kb_search(rowid, claim, mechanism) VALUES (new.rowid, new.claim, new.mechanism);
        END;
    ",
        down: "
        DROP TRIGGER kb_record_au;
        DROP TRIGGER kb_record_ad;
        DROP TRIGGER kb_record_ai;
        DROP TABLE kb_search;
        DROP TABLE kb_record;
    ",
    },
    Migration {
        version: 9,
        up: "
        CREATE TABLE traffic_sample (
            client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            sampled_at TEXT NOT NULL,
            up_bytes   INTEGER NOT NULL,
            down_bytes INTEGER NOT NULL,
            PRIMARY KEY (client_id, sampled_at)
        ) WITHOUT ROWID;
        CREATE INDEX traffic_sample_time ON traffic_sample(sampled_at);
    ",
        down: "
        DROP INDEX traffic_sample_time;
        DROP TABLE traffic_sample;
    ",
    },
    Migration {
        version: 8,
        up: "
        CREATE TABLE sessions (
            id           INTEGER PRIMARY KEY,
            session_hash TEXT NOT NULL UNIQUE,
            token_id     INTEGER NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
            csrf_token   TEXT NOT NULL,
            created_at   INTEGER NOT NULL,
            expires_at   INTEGER NOT NULL,
            last_used_at INTEGER
        );
        CREATE INDEX sessions_token ON sessions(token_id);
    ",
        down: "
        DROP INDEX sessions_token;
        DROP TABLE sessions;
    ",
    },
];

/// A migrated database.
pub struct Database {
    connection: Connection,
}

impl Database {
    /// Open or create a database file, then migrate it to [`SCHEMA_VERSION`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the file cannot be opened, is newer than this build, or a
    /// migration fails.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        Self::prepare(connection)
    }

    /// Open an in-memory database, migrated and ready for tests.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a migration fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(connection: Connection) -> Result<Self, StoreError> {
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        let mut database = Self { connection };
        database.migrate_up()?;
        Ok(database)
    }

    /// The current schema version.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the version cannot be read.
    pub fn schema_version(&self) -> Result<i64, StoreError> {
        self.ensure_migrations_table()?;
        let version = self
            .connection
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get::<_, Option<i64>>(0)
            })?
            .unwrap_or(0);
        Ok(version)
    }

    /// Apply every migration newer than the current version.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TooNew`] when the file is ahead of this build, or
    /// [`StoreError::Migration`] when a step fails. A failing step is rolled back.
    pub fn migrate_up(&mut self) -> Result<(), StoreError> {
        self.ensure_migrations_table()?;
        let current = self.schema_version()?;
        if current > SCHEMA_VERSION {
            return Err(StoreError::TooNew { found: current });
        }

        for migration in MIGRATIONS.iter().filter(|step| step.version > current) {
            let transaction = self.connection.transaction()?;
            transaction
                .execute_batch(migration.up)
                .map_err(|source| StoreError::Migration {
                    version: migration.version,
                    source,
                })?;
            transaction
                .execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    (migration.version, now()),
                )
                .map_err(|source| StoreError::Migration {
                    version: migration.version,
                    source,
                })?;
            transaction.commit()?;
        }
        Ok(())
    }

    /// Revert the newest migration.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Migration`] when the step fails. Dropping data is not reversible:
    /// take a backup first, which is what `CP-08` is for.
    pub fn migrate_down(&mut self) -> Result<(), StoreError> {
        let current = self.schema_version()?;
        let Some(migration) = MIGRATIONS.iter().find(|step| step.version == current) else {
            return Ok(());
        };

        let transaction = self.connection.transaction()?;
        transaction
            .execute_batch(migration.down)
            .map_err(|source| StoreError::Migration {
                version: migration.version,
                source,
            })?;
        transaction
            .execute(
                "DELETE FROM schema_migrations WHERE version = ?1",
                (migration.version,),
            )
            .map_err(|source| StoreError::Migration {
                version: migration.version,
                source,
            })?;
        transaction.commit()?;
        Ok(())
    }

    /// Borrow the connection for queries.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    fn ensure_migrations_table(&self) -> Result<(), StoreError> {
        self.connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                 version    INTEGER PRIMARY KEY,
                 applied_at INTEGER NOT NULL
             );",
        )?;
        Ok(())
    }
}

/// Whether an error is SQLite's UNIQUE constraint (extended code 2067).
pub(crate) fn is_unique_violation(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.code == rusqlite::ErrorCode::ConstraintViolation
                && failure.extended_code.get() == 2067
    )
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_database_migrates_to_the_current_version() {
        let database = Database::open_in_memory().expect("migrates");
        assert_eq!(database.schema_version().expect("version"), SCHEMA_VERSION);

        for table in ["inbounds", "clients", "generations", "audit"] {
            let count: i64 = database
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    (table,),
                    |row| row.get(0),
                )
                .expect("query");
            assert_eq!(count, 1, "table {table} exists");
        }
    }

    #[test]
    fn migration_is_idempotent() {
        let mut database = Database::open_in_memory().expect("migrates");
        database.migrate_up().expect("up");
        database.migrate_up().expect("up again");
        assert_eq!(database.schema_version().expect("version"), SCHEMA_VERSION);
    }

    #[test]
    fn migrating_down_removes_the_tables_and_is_idempotent() {
        let mut database = Database::open_in_memory().expect("migrates");
        while database.schema_version().expect("version") > 0 {
            database.migrate_down().expect("down");
        }
        assert_eq!(database.schema_version().expect("version"), 0);

        let count: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'clients'",
                [],
                |row| row.get(0),
            )
            .expect("query");
        assert_eq!(count, 0, "clients is dropped");

        database.migrate_down().expect("down again");
    }

    #[test]
    fn a_client_email_is_unique() {
        let database = Database::open_in_memory().expect("migrates");
        database
            .connection()
            .execute(
                "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('in', 'vless', 0)",
                [],
            )
            .expect("inbound");
        let insert = "INSERT INTO clients (email, inbound_id, secret, created_at) VALUES ('a@example', 1, 's', 0)";
        database.connection().execute(insert, []).expect("first");
        assert!(database.connection().execute(insert, []).is_err());
    }

    #[test]
    fn foreign_keys_are_enforced() {
        let database = Database::open_in_memory().expect("migrates");
        let result = database.connection().execute(
            "INSERT INTO clients (email, inbound_id, secret, created_at) VALUES ('a@example', 99, 's', 0)",
            [],
        );
        assert!(result.is_err(), "the inbound does not exist");
    }

    #[test]
    fn only_one_generation_can_be_current() {
        let database = Database::open_in_memory().expect("migrates");
        database
            .connection()
            .execute(
                "INSERT INTO generations (created_at, document, current) VALUES (0, '{}', 1)",
                [],
            )
            .expect("first current");
        let second = database.connection().execute(
            "INSERT INTO generations (created_at, document, current) VALUES (1, '{}', 1)",
            [],
        );
        assert!(second.is_err(), "a second current generation is refused");
    }

    #[test]
    fn a_file_database_survives_reopening() {
        let path = std::env::temp_dir().join(format!("ordonnanz-store-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let database = Database::open(&path).expect("opens");
            database
                .connection()
                .execute(
                    "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('in', 'trojan', 0)",
                    [],
                )
                .expect("insert");
        }
        let database = Database::open(&path).expect("reopens");
        let tag: String = database
            .connection()
            .query_row("SELECT tag FROM inbounds", [], |row| row.get(0))
            .expect("reads");
        assert_eq!(tag, "in");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
    #[test]
    fn upgrade_from_v1_preserves_data_and_rolls_back_across_versions() {
        let path =
            std::env::temp_dir().join(format!("ordonnanz-upgrade-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let connection = Connection::open(&path).expect("open raw");
            connection
                .execute_batch(
                    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
                )
                .expect("migrations table");
            let v1 = MIGRATIONS
                .iter()
                .find(|migration| migration.version == 1)
                .expect("v1 migration");
            connection.execute_batch(v1.up).expect("apply v1");
            connection
                .execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (1, 0)",
                    [],
                )
                .expect("record v1");
            connection
                .execute(
                    "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('legacy', 'trojan', 1)",
                    [],
                )
                .expect("legacy inbound");
            connection
                .execute(
                    "INSERT INTO clients (email, inbound_id, secret, enabled, created_at)
                     VALUES ('legacy@example', 1, 'secret', 1, 2)",
                    [],
                )
                .expect("legacy client");
        }
        let mut database = Database::open(&path).expect("upgrades to current");
        assert_eq!(database.schema_version().expect("version"), SCHEMA_VERSION);
        let (email, inbound_id, sub_id, total_bytes, ip_limit): (
            String,
            i64,
            String,
            i64,
            Option<i64>,
        ) = database
            .connection()
            .query_row(
                "SELECT email, inbound_id, sub_id, total_bytes, ip_limit FROM clients WHERE email = 'legacy@example'",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .expect("legacy client survives upgrade");
        assert_eq!(email, "legacy@example");
        assert_eq!(inbound_id, 1);
        assert_eq!(sub_id.len(), 32);
        assert_eq!(total_bytes, 0);
        assert_eq!(ip_limit, None);
        for table in ["sessions", "traffic_sample", "policy", "local_observation"] {
            let exists: i64 = database
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .expect("table query");
            assert_eq!(exists, 1, "upgraded table {table} exists");
        }

        // Roll back to the legacy schema, then upgrade again without losing base data.
        while database.schema_version().expect("version") > 1 {
            database.migrate_down().expect("down");
        }
        assert_eq!(database.schema_version().expect("version"), 1);
        let tag: String = database
            .connection()
            .query_row("SELECT tag FROM inbounds", [], |row| row.get(0))
            .expect("legacy inbound survives rollback");
        assert_eq!(tag, "legacy");
        database.migrate_up().expect("re-upgrade");
        assert_eq!(database.schema_version().expect("version"), SCHEMA_VERSION);
        let email: String = database
            .connection()
            .query_row("SELECT email FROM clients", [], |row| row.get(0))
            .expect("legacy client survives re-upgrade");
        assert_eq!(email, "legacy@example");
        drop(database);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}
