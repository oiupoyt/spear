//! Append-only Workshop event storage with deterministic replay and projection checkpoints.

use crate::schema::{SchemaError, migrate_workshop_schema, open_sqlite_connection};
use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, Row, params};
use spear_core::domain::{AnyOpaqueId, EventEnvelope, EventId, OpaqueId, PrincipalId, WorkshopId};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use thiserror::Error;

static PROJECTION_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]{0,127}$").unwrap());

#[derive(Debug, Error)]
pub enum EventStoreError {
    #[error("Schema error: {0}")]
    Schema(#[from] SchemaError),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Domain validation error: {0}")]
    Domain(#[from] spear_core::domain::DomainError),
    #[error("Event identity {0:?} was reused with different content")]
    IdempotencyConflict(String),
    #[error("Stored event {0} failed its content integrity check")]
    EventIntegrity(String),
    #[error("{0}")]
    InvalidState(String),
}

#[derive(Debug, Clone)]
pub struct StoredEvent {
    pub position: i64,
    pub envelope: EventEnvelope,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AppendResult {
    pub event: StoredEvent,
    pub inserted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionCheckpoint {
    pub name: String,
    pub version: i64,
    pub last_position: i64,
}

pub trait Projection {
    fn name(&self) -> &str;
    fn version(&self) -> i64;
    fn prepare_rebuild(&self, _conn: &Connection) -> Result<(), EventStoreError> {
        Ok(())
    }
    fn reset(&self, conn: &Connection) -> Result<(), EventStoreError>;
    fn apply(&self, conn: &Connection, event: &StoredEvent) -> Result<(), EventStoreError>;
    fn finish_rebuild(&self, _conn: &Connection) -> Result<(), EventStoreError> {
        Ok(())
    }
}

pub fn format_timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub fn parse_timestamp(value: &str) -> Result<DateTime<Utc>, EventStoreError> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| EventStoreError::InvalidState(format!("invalid timestamp {value:?}: {e}")))
}

#[derive(Clone)]
pub struct WorkshopEventStore {
    conn: Arc<Mutex<Connection>>,
}

impl WorkshopEventStore {
    pub fn open(path: &Path) -> Result<Self, EventStoreError> {
        let conn = open_sqlite_connection(path)?;
        migrate_workshop_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn from_connection(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn connection(&self) -> &Arc<Mutex<Connection>> {
        &self.conn
    }

    pub fn schema_version(&self) -> Result<i64, EventStoreError> {
        let conn = self.conn.lock().unwrap();
        let ver: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM workshop_schema_migrations",
            [],
            |r| r.get(0),
        )?;
        Ok(ver)
    }

    pub fn schema_tables(&self) -> Result<BTreeSet<String>, EventStoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut set = BTreeSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    }

    pub fn append(&self, envelope: &EventEnvelope) -> Result<AppendResult, EventStoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let res = Self::append_in_transaction(&tx, envelope)?;
        tx.commit()?;
        Ok(res)
    }

    pub fn append_in_transaction(
        conn: &Connection,
        envelope: &EventEnvelope,
    ) -> Result<AppendResult, EventStoreError> {
        let actor_str = envelope.actor_principal_id.as_ref().map(|p| p.as_str());
        let occurred = format_timestamp(envelope.occurred_at);
        let insert_res = conn.execute(
            r#"
            INSERT INTO event_log (
                event_id, envelope_version, event_type, event_version,
                workshop_id, aggregate_type, aggregate_id,
                actor_principal_id, occurred_at, idempotency_key,
                payload_json, metadata_json, content_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            params![
                envelope.event_id.as_str(),
                envelope.envelope_version,
                envelope.event_type,
                envelope.event_version,
                envelope.workshop_id.as_str(),
                envelope.aggregate_type,
                envelope.aggregate_id.as_str(),
                actor_str,
                occurred,
                envelope.idempotency_key,
                envelope.payload_json(),
                envelope.metadata_json(),
                envelope.content_hash(),
            ],
        );

        match insert_res {
            Ok(_) => {
                let pos = conn.last_insert_rowid();
                let ev = Self::event_at_position(conn, pos)?;
                Ok(AppendResult {
                    event: ev,
                    inserted: true,
                })
            }
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                let Some(existing) = Self::find_existing(conn, envelope)? else {
                    return Err(EventStoreError::Sqlite(rusqlite::Error::SqliteFailure(
                        err, None,
                    )));
                };
                if existing.envelope.content_hash() != envelope.content_hash() {
                    let identity = envelope
                        .idempotency_key
                        .as_deref()
                        .unwrap_or_else(|| envelope.event_id.as_str());
                    return Err(EventStoreError::IdempotencyConflict(identity.to_string()));
                }
                Ok(AppendResult {
                    event: existing,
                    inserted: false,
                })
            }
            Err(e) => Err(EventStoreError::Sqlite(e)),
        }
    }

    fn find_existing(
        conn: &Connection,
        envelope: &EventEnvelope,
    ) -> Result<Option<StoredEvent>, EventStoreError> {
        let mut rows = Vec::new();
        if let Some(ref idem) = envelope.idempotency_key {
            let mut stmt = conn.prepare(
                "SELECT * FROM event_log WHERE event_id = ?1 OR idempotency_key = ?2 ORDER BY position",
            )?;
            let iter = stmt.query_map(
                params![envelope.event_id.as_str(), idem],
                Self::row_to_stored,
            )?;
            for r in iter {
                rows.push(r??);
            }
        } else {
            let mut stmt =
                conn.prepare("SELECT * FROM event_log WHERE event_id = ?1 ORDER BY position")?;
            let iter = stmt.query_map(params![envelope.event_id.as_str()], Self::row_to_stored)?;
            for r in iter {
                rows.push(r??);
            }
        }
        if rows.len() > 1 {
            return Err(EventStoreError::IdempotencyConflict(
                "event_id and idempotency_key resolve to different existing events".into(),
            ));
        }
        Ok(rows.into_iter().next())
    }

    fn event_at_position(conn: &Connection, position: i64) -> Result<StoredEvent, EventStoreError> {
        conn.query_row(
            "SELECT * FROM event_log WHERE position = ?1",
            params![position],
            Self::row_to_stored,
        )?
    }

    fn row_to_stored(row: &Row<'_>) -> rusqlite::Result<Result<StoredEvent, EventStoreError>> {
        let position: i64 = row.get("position")?;
        let event_id_s: String = row.get("event_id")?;
        let event_type: String = row.get("event_type")?;
        let event_version: i64 = row.get("event_version")?;
        let workshop_id_s: String = row.get("workshop_id")?;
        let aggregate_type: String = row.get("aggregate_type")?;
        let aggregate_id_s: String = row.get("aggregate_id")?;
        let actor_s: Option<String> = row.get("actor_principal_id")?;
        let occurred_s: String = row.get("occurred_at")?;
        let idempotency_key: Option<String> = row.get("idempotency_key")?;
        let payload_s: String = row.get("payload_json")?;
        let metadata_s: String = row.get("metadata_json")?;
        let content_hash: String = row.get("content_hash")?;
        let recorded_s: String = row.get("recorded_at")?;

        Ok((|| -> Result<StoredEvent, EventStoreError> {
            let event_id = EventId::parse(&event_id_s)?;
            let workshop_id = WorkshopId::parse(&workshop_id_s)?;
            let aggregate_id = AnyOpaqueId::parse(&aggregate_id_s)?;
            let actor = actor_s.as_deref().map(PrincipalId::parse).transpose()?;
            let occurred_at = parse_timestamp(&occurred_s)?;
            let recorded_at = parse_timestamp(&recorded_s)?;
            let payload: serde_json::Value = serde_json::from_str(&payload_s)
                .map_err(|e| EventStoreError::InvalidState(e.to_string()))?;
            let metadata: serde_json::Value = serde_json::from_str(&metadata_s)
                .map_err(|e| EventStoreError::InvalidState(e.to_string()))?;
            let envelope = EventEnvelope::create(
                event_type,
                event_version,
                workshop_id,
                aggregate_type,
                aggregate_id,
                occurred_at,
                payload,
                Some(event_id),
                actor,
                idempotency_key,
                Some(metadata),
            )?;
            if envelope.content_hash() != content_hash {
                return Err(EventStoreError::EventIntegrity(
                    envelope.event_id.to_string(),
                ));
            }
            Ok(StoredEvent {
                position,
                envelope,
                recorded_at,
            })
        })())
    }

    pub fn read_events(
        &self,
        after_position: i64,
        limit: Option<i64>,
    ) -> Result<Vec<StoredEvent>, EventStoreError> {
        let conn = self.conn.lock().unwrap();
        Self::read_events_in_conn(&conn, after_position, limit)
    }

    pub fn read_events_in_conn(
        conn: &Connection,
        after_position: i64,
        limit: Option<i64>,
    ) -> Result<Vec<StoredEvent>, EventStoreError> {
        if after_position < 0 {
            return Err(EventStoreError::InvalidState(
                "after_position must be non-negative".into(),
            ));
        }
        let mut out = Vec::new();
        if let Some(lim) = limit {
            if lim < 1 {
                return Err(EventStoreError::InvalidState(
                    "limit must be positive when supplied".into(),
                ));
            }
            let mut stmt = conn.prepare(
                "SELECT * FROM event_log WHERE position > ?1 ORDER BY position LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![after_position, lim], Self::row_to_stored)?;
            for r in rows {
                out.push(r??);
            }
        } else {
            let mut stmt =
                conn.prepare("SELECT * FROM event_log WHERE position > ?1 ORDER BY position")?;
            let rows = stmt.query_map(params![after_position], Self::row_to_stored)?;
            for r in rows {
                out.push(r??);
            }
        }
        Ok(out)
    }

    pub fn event_by_idempotency_key(
        &self,
        key: &str,
    ) -> Result<Option<StoredEvent>, EventStoreError> {
        let conn = self.conn.lock().unwrap();
        let res = conn
            .query_row(
                "SELECT * FROM event_log WHERE idempotency_key = ?1",
                params![key],
                Self::row_to_stored,
            )
            .optional()?;
        res.transpose()
    }

    pub fn rebuild_projection<P: Projection>(
        &self,
        projection: &P,
    ) -> Result<ProjectionCheckpoint, EventStoreError> {
        validate_projection_metadata(projection)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        projection.prepare_rebuild(&tx)?;
        projection.reset(&tx)?;
        let events = Self::read_events_in_conn(&tx, 0, None)?;
        let mut last_pos = 0i64;
        for ev in &events {
            projection.apply(&tx, ev)?;
            last_pos = ev.position;
        }
        projection.finish_rebuild(&tx)?;
        let cp = upsert_checkpoint(&tx, projection.name(), projection.version(), last_pos)?;
        tx.commit()?;
        Ok(cp)
    }

    pub fn project_pending<P: Projection>(
        &self,
        projection: &P,
    ) -> Result<ProjectionCheckpoint, EventStoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let cp = Self::project_pending_in_transaction(&tx, projection)?;
        tx.commit()?;
        Ok(cp)
    }

    pub fn project_pending_in_transaction<P: Projection>(
        conn: &Connection,
        projection: &P,
    ) -> Result<ProjectionCheckpoint, EventStoreError> {
        validate_projection_metadata(projection)?;
        let stored = get_checkpoint(conn, projection.name())?;
        let mut rebuilding = false;
        let after_pos = match stored {
            None => {
                rebuilding = true;
                projection.prepare_rebuild(conn)?;
                projection.reset(conn)?;
                0
            }
            Some(ref cp) if cp.version > projection.version() => {
                return Err(EventStoreError::InvalidState(format!(
                    "Projection {:?} is at version {}, newer than {}",
                    projection.name(),
                    cp.version,
                    projection.version()
                )));
            }
            Some(ref cp) if cp.version < projection.version() => {
                rebuilding = true;
                projection.prepare_rebuild(conn)?;
                projection.reset(conn)?;
                0
            }
            Some(ref cp) => cp.last_position,
        };
        let events = Self::read_events_in_conn(conn, after_pos, None)?;
        let mut last_pos = after_pos;
        for ev in &events {
            projection.apply(conn, ev)?;
            last_pos = ev.position;
        }
        if rebuilding {
            projection.finish_rebuild(conn)?;
        }
        upsert_checkpoint(conn, projection.name(), projection.version(), last_pos)
    }
}

fn validate_projection_metadata<P: Projection>(projection: &P) -> Result<(), EventStoreError> {
    if !PROJECTION_NAME_RE.is_match(projection.name()) {
        return Err(EventStoreError::InvalidState(format!(
            "Invalid projection name {:?}",
            projection.name()
        )));
    }
    if projection.version() < 1 {
        return Err(EventStoreError::InvalidState(
            "Projection version must be positive".into(),
        ));
    }
    Ok(())
}

fn get_checkpoint(
    conn: &Connection,
    name: &str,
) -> Result<Option<ProjectionCheckpoint>, EventStoreError> {
    conn.query_row(
        "SELECT name, version, last_position FROM projection_checkpoints WHERE name = ?1",
        params![name],
        |r| {
            Ok(ProjectionCheckpoint {
                name: r.get(0)?,
                version: r.get(1)?,
                last_position: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(EventStoreError::Sqlite)
}

fn upsert_checkpoint(
    conn: &Connection,
    name: &str,
    version: i64,
    last_position: i64,
) -> Result<ProjectionCheckpoint, EventStoreError> {
    let now = format_timestamp(Utc::now());
    conn.execute(
        r#"
        INSERT INTO projection_checkpoints (name, version, last_position, updated_at)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(name) DO UPDATE SET
            version = excluded.version,
            last_position = excluded.last_position,
            updated_at = excluded.updated_at
        "#,
        params![name, version, last_position, now],
    )?;
    Ok(ProjectionCheckpoint {
        name: name.to_string(),
        version,
        last_position,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spear_core::domain::WorkshopEventType;
    use tempfile::NamedTempFile;

    struct NoopProjection;
    impl Projection for NoopProjection {
        fn name(&self) -> &str {
            "noop"
        }
        fn version(&self) -> i64 {
            1
        }
        fn reset(&self, _conn: &Connection) -> Result<(), EventStoreError> {
            Ok(())
        }
        fn apply(&self, _conn: &Connection, _event: &StoredEvent) -> Result<(), EventStoreError> {
            Ok(())
        }
    }

    #[test]
    fn append_idempotent_and_replay_check() {
        let f = NamedTempFile::new().unwrap();
        let store = WorkshopEventStore::open(f.path()).unwrap();
        let wsp = WorkshopId::new();
        let now = Utc::now();
        let env = EventEnvelope::create(
            WorkshopEventType::WorkshopCreated.as_str(),
            1,
            wsp.clone(),
            "workshop",
            AnyOpaqueId::from(&wsp),
            now,
            serde_json::json!({"name": "Spear"}),
            None,
            None,
            Some("boot-1".into()),
            None,
        )
        .unwrap();

        let r1 = store.append(&env).unwrap();
        assert!(r1.inserted);
        let r2 = store.append(&env).unwrap();
        assert!(!r2.inserted);
        assert_eq!(r1.event.position, r2.event.position);

        let cp = store.project_pending(&NoopProjection).unwrap();
        assert_eq!(cp.last_position, r1.event.position);
    }
}
