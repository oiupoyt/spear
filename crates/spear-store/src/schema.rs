//! SQLite schema initialization and additive Workshop migrations (v1..=v96).

use crate::schema_migrations::{MIGRATIONS, WORKSHOP_SCHEMA_VERSION};
use rusqlite::{Connection, params};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Workshop schema is newer than this Spear build: {0:?}")]
    SchemaTooNew(Vec<i64>),
    #[error("{0}")]
    Migration(String),
}

const RUN_KIND_SCOPED_IDENTITY_STATEMENTS: &[&str] = &[
    "ALTER TABLE runs RENAME TO runs_v74",
    r####"
    CREATE TABLE runs (
        id TEXT PRIMARY KEY,
        workshop_id TEXT NOT NULL REFERENCES workshops(id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
        requested_by_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE RESTRICT,
        agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
        inbound_message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE RESTRICT,
        status TEXT NOT NULL CHECK (
            status IN ('accepted', 'started', 'completed', 'failed', 'cancelled')
        ),
        accepted_at TEXT NOT NULL,
        started_at TEXT,
        terminal_at TEXT,
        terminal_code TEXT,
        last_event_position INTEGER NOT NULL UNIQUE
            REFERENCES event_log(position) ON DELETE RESTRICT,
        cancellation_requested_at TEXT,
        cancellation_code TEXT,
        result_message_id TEXT REFERENCES messages(id) ON DELETE RESTRICT,
        agent_definition_revision_id TEXT
            REFERENCES agent_definition_revisions(id) ON DELETE RESTRICT,
        runtime_profile_id TEXT,
        sponsor_principal_id TEXT REFERENCES principals(id) ON DELETE RESTRICT,
        parent_run_id TEXT REFERENCES runs(id) ON DELETE RESTRICT,
        delegation_id TEXT,
        kind TEXT NOT NULL DEFAULT 'respond' CHECK (kind IN ('respond', 'observe')),
        observation_scope_kind TEXT CHECK (
            observation_scope_kind IS NULL OR observation_scope_kind IN ('channel', 'thread')
        ),
        observation_scope_id TEXT,
        observed_from_event_position INTEGER REFERENCES event_log(position) ON DELETE RESTRICT,
        observed_through_event_position INTEGER REFERENCES event_log(position) ON DELETE RESTRICT,
        observed_message_ids_json TEXT CHECK (
            observed_message_ids_json IS NULL OR (
                json_valid(observed_message_ids_json)
                AND json_type(observed_message_ids_json) = 'array'
            )
        ),
        human_anchor_message_id TEXT REFERENCES messages(id) ON DELETE RESTRICT,
        standing_subscription_started_event_position INTEGER
            REFERENCES event_log(position) ON DELETE RESTRICT,
        standing_outcome TEXT CHECK (
            standing_outcome IS NULL OR standing_outcome IN (
                'spoke', 'silent', 'publication_suppressed'
            )
        ),
        CHECK (
            (status = 'accepted' AND started_at IS NULL
                AND terminal_at IS NULL AND terminal_code IS NULL)
            OR (status = 'started' AND started_at IS NOT NULL
                AND terminal_at IS NULL AND terminal_code IS NULL)
            OR (status = 'completed' AND started_at IS NOT NULL
                AND terminal_at IS NOT NULL AND terminal_code IS NULL)
            OR (status = 'failed' AND started_at IS NOT NULL
                AND terminal_at IS NOT NULL AND terminal_code IS NOT NULL)
            OR (status = 'cancelled' AND terminal_at IS NOT NULL
                AND terminal_code IS NOT NULL)
        )
    )
    "####,
    r####"
    INSERT INTO runs (
        id, workshop_id, channel_id, requested_by_principal_id, agent_id,
        inbound_message_id, status, accepted_at, started_at, terminal_at,
        terminal_code, last_event_position, cancellation_requested_at,
        cancellation_code, result_message_id, agent_definition_revision_id,
        runtime_profile_id, sponsor_principal_id, parent_run_id, delegation_id,
        kind, observation_scope_kind, observation_scope_id,
        observed_from_event_position, observed_through_event_position,
        observed_message_ids_json, human_anchor_message_id,
        standing_subscription_started_event_position, standing_outcome
    ) SELECT
        id, workshop_id, channel_id, requested_by_principal_id, agent_id,
        inbound_message_id, status, accepted_at, started_at, terminal_at,
        terminal_code, last_event_position, cancellation_requested_at,
        cancellation_code, result_message_id, agent_definition_revision_id,
        runtime_profile_id, sponsor_principal_id, parent_run_id, delegation_id,
        kind, observation_scope_kind, observation_scope_id,
        observed_from_event_position, observed_through_event_position,
        observed_message_ids_json, human_anchor_message_id,
        standing_subscription_started_event_position, standing_outcome
    FROM runs_v74
    "####,
    "DROP TABLE runs_v74",
    "CREATE INDEX runs_channel_status_idx ON runs (channel_id, status, accepted_at)",
    "CREATE INDEX runs_agent_status_idx ON runs (agent_id, status, accepted_at)",
    "CREATE INDEX runs_agent_definition_revision_idx ON runs (agent_definition_revision_id, accepted_at)",
    "CREATE UNIQUE INDEX runs_delegation_idx ON runs (delegation_id) WHERE delegation_id IS NOT NULL",
    "CREATE INDEX runs_parent_run_idx ON runs (parent_run_id, accepted_at) WHERE parent_run_id IS NOT NULL",
    "CREATE INDEX runs_kind_status_idx ON runs (kind, status, accepted_at)",
    "CREATE UNIQUE INDEX runs_respond_inbound_agent_idx ON runs (inbound_message_id, agent_id) WHERE kind = 'respond'",
    "CREATE UNIQUE INDEX runs_observe_batch_idx ON runs (channel_id, agent_id, observation_scope_id, observed_from_event_position, observed_through_event_position) WHERE kind = 'observe' AND status IN ('accepted', 'started')",
];

/// Restrict SQLite main and sidecar files to mode `0o600`.
pub fn restrict_database_path(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn restrict_sqlite_sidecars(path: &Path) {
    let base = path.to_string_lossy();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let p = Path::new(&format!("{base}{suffix}")).to_path_buf();
        if p.exists() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
        }
    }
}

pub fn open_sqlite_connection(path: &Path) -> Result<Connection, SchemaError> {
    restrict_database_path(path)?;
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;",
    )?;
    restrict_sqlite_sidecars(path);
    Ok(conn)
}

fn migrate_run_kind_scoped_identity(conn: &Connection) -> Result<(), SchemaError> {
    conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")?;
    let res = (|| -> Result<(), SchemaError> {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        for stmt in RUN_KIND_SCOPED_IDENTITY_STATEMENTS {
            conn.execute_batch(stmt)?;
        }
        let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let has_gaps = fk_stmt.query([])?.next()?.is_some();
        if has_gaps {
            return Err(SchemaError::Migration(
                "Run identity migration created foreign-key gaps".into(),
            ));
        }
        conn.execute(
            "INSERT INTO workshop_schema_migrations (version, name) VALUES (?1, ?2)",
            params![75i64, "run_kind_scoped_identity"],
        )?;
        conn.execute_batch("COMMIT")?;
        Ok(())
    })();
    if res.is_err() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    let _ = conn.execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;");
    res
}

/// Apply all pending additive Workshop schema migrations (v1..=v96).
pub fn migrate_workshop_schema(conn: &Connection) -> Result<(), SchemaError> {
    conn.execute_batch("PRAGMA foreign_keys=ON")?;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let init_res = (|| -> Result<HashSet<i64>, SchemaError> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS workshop_schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            )
            "#,
        )?;
        let mut stmt = conn.prepare("SELECT version FROM workshop_schema_migrations")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        let mut applied = HashSet::new();
        for r in rows {
            applied.insert(r?);
        }
        let mut newer: Vec<i64> = applied
            .iter()
            .copied()
            .filter(|v| *v > WORKSHOP_SCHEMA_VERSION)
            .collect();
        newer.sort_unstable();
        if !newer.is_empty() {
            return Err(SchemaError::SchemaTooNew(newer));
        }
        Ok(applied)
    })();

    let mut applied = match init_res {
        Ok(a) => a,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(e);
        }
    };
    conn.execute_batch("COMMIT")?;

    for migration in MIGRATIONS {
        if applied.contains(&migration.version) {
            continue;
        }
        if migration.version == 75 {
            migrate_run_kind_scoped_identity(conn)?;
            applied.insert(75);
            continue;
        }
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let step_res = (|| -> Result<(), SchemaError> {
            for stmt in migration.statements {
                conn.execute_batch(stmt)?;
            }
            conn.execute(
                "INSERT INTO workshop_schema_migrations (version, name) VALUES (?1, ?2)",
                params![migration.version, migration.name],
            )?;
            Ok(())
        })();
        match step_res {
            Ok(()) => {
                conn.execute_batch("COMMIT")?;
                applied.insert(migration.version);
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Initialize legacy/compatibility operational tables in `spear.db`.
pub fn init_compat_tables(conn: &Connection) -> Result<(), SchemaError> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res = (|| -> Result<(), SchemaError> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS sessions (
                chat_id INTEGER PRIMARY KEY,
                session_id TEXT NOT NULL,
                model TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                job_type TEXT NOT NULL,
                prompt TEXT NOT NULL,
                schedule_type TEXT NOT NULL,
                schedule_data TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                active INTEGER DEFAULT 1,
                auto_remove INTEGER DEFAULT 0,
                notify_on_check INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS telegram_update_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                update_id INTEGER NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                locked_at TIMESTAMP,
                processed_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                CHECK (status IN ('pending', 'processing', 'done'))
            );
            CREATE TABLE IF NOT EXISTS allowed_workspaces (
                chat_id INTEGER NOT NULL,
                path TEXT NOT NULL,
                PRIMARY KEY (chat_id, path)
            );
            CREATE TABLE IF NOT EXISTS workspace_history (
                path TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                last_used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (path, chat_id)
            );
            CREATE TABLE IF NOT EXISTS memory_projects (
                project_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                workspace_root TEXT NOT NULL UNIQUE,
                memory_enabled INTEGER NOT NULL DEFAULT 1,
                default_scope_for_new_facts TEXT,
                created_by INTEGER NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            "#,
        )?;

        // Evolution check for jobs.notify_on_check
        let mut stmt = conn.prepare("PRAGMA table_info(jobs)")?;
        let job_cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !job_cols.iter().any(|c| c == "notify_on_check") {
            conn.execute_batch("ALTER TABLE jobs ADD COLUMN notify_on_check INTEGER DEFAULT 0")?;
        }
        conn.execute(
            "UPDATE jobs SET job_type = 'agent' WHERE job_type = 'claude'",
            [],
        )?;

        // Evolution check for workspace_history composite PK
        let mut ws_stmt = conn.prepare("PRAGMA table_info(workspace_history)")?;
        let ws_cols: Vec<String> = ws_stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !ws_cols.iter().any(|c| c == "chat_id") {
            conn.execute_batch(
                r#"
                CREATE TABLE workspace_history_new (
                    path TEXT NOT NULL,
                    chat_id INTEGER NOT NULL DEFAULT 0,
                    last_used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (path, chat_id)
                );
                INSERT INTO workspace_history_new (path, last_used_at)
                    SELECT path, last_used_at FROM workspace_history;
                DROP TABLE workspace_history;
                ALTER TABLE workspace_history_new RENAME TO workspace_history;
                "#,
            )?;
        }

        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn runs_all_96_migrations_and_compat_tables() {
        let f = NamedTempFile::new().unwrap();
        let conn = open_sqlite_connection(f.path()).unwrap();
        migrate_workshop_schema(&conn).unwrap();
        init_compat_tables(&conn).unwrap();

        let ver: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM workshop_schema_migrations",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ver, WORKSHOP_SCHEMA_VERSION);

        let table_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(table_count >= 130);

        // Idempotent re-run
        migrate_workshop_schema(&conn).unwrap();
    }
}
