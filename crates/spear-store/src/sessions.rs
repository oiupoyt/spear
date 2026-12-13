//! Operational SQLite state: jobs, settings, Telegram update queue, workspace grants/history, and memory projects.

use crate::schema::{
    SchemaError, init_compat_tables, migrate_workshop_schema, open_sqlite_connection,
};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const JOB_TYPE_REMINDER: &str = "reminder";
pub const JOB_TYPE_AGENT: &str = "agent";

#[derive(Debug, Error)]
pub enum SessionStoreError {
    #[error("Schema error: {0}")]
    Schema(#[from] SchemaError),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    InvalidInput(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: i64,
    pub chat_id: i64,
    pub name: String,
    pub job_type: String,
    pub prompt: String,
    pub schedule_type: String,
    pub schedule_data: String,
    pub created_at: String,
    pub active: bool,
    pub auto_remove: bool,
    pub notify_on_check: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedTelegramUpdate {
    pub id: i64,
    pub update_id: i64,
    pub payload: String,
    pub status: String,
    pub attempt_count: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbMemoryProject {
    pub project_id: String,
    pub display_name: String,
    pub workspace_root: String,
    pub memory_enabled: bool,
    pub default_scope_for_new_facts: Option<String>,
    pub created_by: i64,
}

#[derive(Clone)]
pub struct SessionStore {
    conn: Arc<Mutex<Connection>>,
}

impl SessionStore {
    pub fn open(path: &Path) -> Result<Self, SessionStoreError> {
        let conn = open_sqlite_connection(path)?;
        migrate_workshop_schema(&conn)?;
        init_compat_tables(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn from_connection(conn: Arc<Mutex<Connection>>) -> Result<Self, SessionStoreError> {
        {
            let guard = conn.lock().unwrap();
            init_compat_tables(&guard)?;
        }
        Ok(Self { conn })
    }

    pub fn connection(&self) -> &Arc<Mutex<Connection>> {
        &self.conn
    }

    // ── Settings ──────────────────────────────────────────────────────────

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    // ── Legacy sessions table ─────────────────────────────────────────────

    pub fn get_session(
        &self,
        chat_id: i64,
    ) -> Result<Option<(String, Option<String>)>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT session_id, model FROM sessions WHERE chat_id = ?1",
                params![chat_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn upsert_session(
        &self,
        chat_id: i64,
        session_id: &str,
        model: Option<&str>,
    ) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO sessions (chat_id, session_id, model, last_used_at)
            VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP)
            ON CONFLICT(chat_id) DO UPDATE SET
                session_id = excluded.session_id,
                model = COALESCE(excluded.model, sessions.model),
                last_used_at = CURRENT_TIMESTAMP
            "#,
            params![chat_id, session_id, model],
        )?;
        Ok(())
    }

    pub fn clear_session(&self, chat_id: i64) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE chat_id = ?1", params![chat_id])?;
        Ok(())
    }

    // ── Jobs ──────────────────────────────────────────────────────────────

    pub fn create_job(
        &self,
        chat_id: i64,
        name: &str,
        job_type: &str,
        prompt: &str,
        schedule_type: &str,
        schedule_data: &str,
        auto_remove: bool,
        notify_on_check: bool,
    ) -> Result<i64, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO jobs (chat_id, name, job_type, prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)
            "#,
            params![
                chat_id,
                name,
                job_type,
                prompt,
                schedule_type,
                schedule_data,
                i64::from(auto_remove),
                i64::from(notify_on_check)
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_active_jobs(
        &self,
        chat_id: Option<i64>,
    ) -> Result<Vec<JobRecord>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(cid) = chat_id {
            let mut stmt = conn.prepare(
                "SELECT id, chat_id, name, job_type, prompt, schedule_type, schedule_data, created_at, active, auto_remove, notify_on_check FROM jobs WHERE active = 1 AND chat_id = ?1 ORDER BY id",
            )?;
            for row in stmt.query_map(params![cid], row_to_job)? {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, chat_id, name, job_type, prompt, schedule_type, schedule_data, created_at, active, auto_remove, notify_on_check FROM jobs WHERE active = 1 ORDER BY id",
            )?;
            for row in stmt.query_map([], row_to_job)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn get_job(
        &self,
        job_id: i64,
        chat_id: Option<i64>,
    ) -> Result<Option<JobRecord>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        if let Some(cid) = chat_id {
            Ok(conn
                .query_row(
                    "SELECT id, chat_id, name, job_type, prompt, schedule_type, schedule_data, created_at, active, auto_remove, notify_on_check FROM jobs WHERE id = ?1 AND chat_id = ?2 AND active = 1",
                    params![job_id, cid],
                    row_to_job,
                )
                .optional()?)
        } else {
            Ok(conn
                .query_row(
                    "SELECT id, chat_id, name, job_type, prompt, schedule_type, schedule_data, created_at, active, auto_remove, notify_on_check FROM jobs WHERE id = ?1 AND active = 1",
                    params![job_id],
                    row_to_job,
                )
                .optional()?)
        }
    }

    pub fn deactivate_job(
        &self,
        job_id: i64,
        chat_id: Option<i64>,
    ) -> Result<bool, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = if let Some(cid) = chat_id {
            conn.execute(
                "UPDATE jobs SET active = 0 WHERE id = ?1 AND chat_id = ?2 AND active = 1",
                params![job_id, cid],
            )?
        } else {
            conn.execute(
                "UPDATE jobs SET active = 0 WHERE id = ?1 AND active = 1",
                params![job_id],
            )?
        };
        Ok(changed > 0)
    }

    pub fn update_job_fields(
        &self,
        job_id: i64,
        chat_id: i64,
        name: Option<&str>,
        prompt: Option<&str>,
        schedule_type: Option<&str>,
        schedule_data: Option<&str>,
        auto_remove: Option<bool>,
        notify_on_check: Option<bool>,
    ) -> Result<bool, SessionStoreError> {
        let Some(existing) = self.get_job(job_id, Some(chat_id))? else {
            return Ok(false);
        };
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute(
            r#"
            UPDATE jobs SET
                name = ?1,
                prompt = ?2,
                schedule_type = ?3,
                schedule_data = ?4,
                auto_remove = ?5,
                notify_on_check = ?6
            WHERE id = ?7 AND chat_id = ?8 AND active = 1
            "#,
            params![
                name.unwrap_or(&existing.name),
                prompt.unwrap_or(&existing.prompt),
                schedule_type.unwrap_or(&existing.schedule_type),
                schedule_data.unwrap_or(&existing.schedule_data),
                i64::from(auto_remove.unwrap_or(existing.auto_remove)),
                i64::from(notify_on_check.unwrap_or(existing.notify_on_check)),
                job_id,
                chat_id,
            ],
        )?;
        Ok(changed > 0)
    }

    // ── Telegram durable update queue ─────────────────────────────────────

    pub fn enqueue_telegram_update(
        &self,
        update_id: i64,
        payload: &str,
    ) -> Result<bool, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute(
            "INSERT OR IGNORE INTO telegram_update_queue (update_id, payload, status) VALUES (?1, ?2, 'pending')",
            params![update_id, payload],
        )?;
        Ok(changed > 0)
    }

    pub fn requeue_processing_telegram_updates(&self) -> Result<usize, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let count = conn.execute(
            "UPDATE telegram_update_queue SET status = 'pending', locked_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE status = 'processing'",
            [],
        )?;
        Ok(count)
    }

    pub fn claim_next_telegram_update(
        &self,
    ) -> Result<Option<QueuedTelegramUpdate>, SessionStoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let item: Option<QueuedTelegramUpdate> = tx
            .query_row(
                "SELECT id, update_id, payload, status, attempt_count, last_error FROM telegram_update_queue WHERE status = 'pending' ORDER BY id LIMIT 1",
                [],
                |r| {
                    Ok(QueuedTelegramUpdate {
                        id: r.get(0)?,
                        update_id: r.get(1)?,
                        payload: r.get(2)?,
                        status: r.get(3)?,
                        attempt_count: r.get(4)?,
                        last_error: r.get(5)?,
                    })
                },
            )
            .optional()?;
        if let Some(ref u) = item {
            tx.execute(
                "UPDATE telegram_update_queue SET status = 'processing', attempt_count = attempt_count + 1, locked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?1",
                params![u.id],
            )?;
        }
        tx.commit()?;
        Ok(item)
    }

    pub fn complete_telegram_update(&self, id: i64) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE telegram_update_queue SET status = 'done', processed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn fail_telegram_update(
        &self,
        id: i64,
        error: &str,
        requeue: bool,
    ) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let status = if requeue { "pending" } else { "done" };
        conn.execute(
            "UPDATE telegram_update_queue SET status = ?1, last_error = ?2, locked_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?3",
            params![status, error, id],
        )?;
        Ok(())
    }

    // ── Workspaces ────────────────────────────────────────────────────────

    pub fn allow_workspace(&self, chat_id: i64, path: &str) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO allowed_workspaces (chat_id, path) VALUES (?1, ?2)",
            params![chat_id, path],
        )?;
        Ok(())
    }

    pub fn deny_workspace(&self, chat_id: i64, path: &str) -> Result<bool, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM allowed_workspaces WHERE chat_id = ?1 AND path = ?2",
            params![chat_id, path],
        )?;
        Ok(n > 0)
    }

    pub fn list_allowed_workspaces(&self, chat_id: i64) -> Result<Vec<String>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT path FROM allowed_workspaces WHERE chat_id = ?1 ORDER BY path")?;
        let rows = stmt.query_map(params![chat_id], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn record_workspace_history(
        &self,
        chat_id: i64,
        path: &str,
    ) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO workspace_history (path, chat_id, last_used_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(path, chat_id) DO UPDATE SET last_used_at = excluded.last_used_at
            "#,
            params![path, chat_id, now],
        )?;
        Ok(())
    }

    pub fn list_workspace_history(&self, chat_id: i64) -> Result<Vec<String>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT path FROM workspace_history WHERE chat_id = ?1 ORDER BY last_used_at DESC",
        )?;
        let rows = stmt.query_map(params![chat_id], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    // ── DB Memory Projects ────────────────────────────────────────────────

    pub fn register_memory_project(
        &self,
        project: &DbMemoryProject,
    ) -> Result<(), SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO memory_projects (project_id, display_name, workspace_root, memory_enabled, default_scope_for_new_facts, created_by)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![
                project.project_id,
                project.display_name,
                project.workspace_root,
                i64::from(project.memory_enabled),
                project.default_scope_for_new_facts,
                project.created_by,
            ],
        )?;
        Ok(())
    }

    pub fn unregister_memory_project(&self, project_id: &str) -> Result<bool, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM memory_projects WHERE project_id = ?1",
            params![project_id],
        )?;
        Ok(n > 0)
    }

    pub fn list_memory_projects(&self) -> Result<Vec<DbMemoryProject>, SessionStoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT project_id, display_name, workspace_root, memory_enabled, default_scope_for_new_facts, created_by FROM memory_projects ORDER BY project_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DbMemoryProject {
                project_id: r.get(0)?,
                display_name: r.get(1)?,
                workspace_root: r.get(2)?,
                memory_enabled: r.get::<_, i64>(3)? != 0,
                default_scope_for_new_facts: r.get(4)?,
                created_by: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

fn row_to_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        id: r.get(0)?,
        chat_id: r.get(1)?,
        name: r.get(2)?,
        job_type: r.get(3)?,
        prompt: r.get(4)?,
        schedule_type: r.get(5)?,
        schedule_data: r.get(6)?,
        created_at: r.get(7)?,
        active: r.get::<_, i64>(8)? != 0,
        auto_remove: r.get::<_, i64>(9)? != 0,
        notify_on_check: r.get::<_, i64>(10)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn job_and_telegram_queue_crud() {
        let f = NamedTempFile::new().unwrap();
        let store = SessionStore::open(f.path()).unwrap();
        let jid = store
            .create_job(
                100,
                "check",
                JOB_TYPE_REMINDER,
                "ping",
                "once",
                "{}",
                true,
                false,
            )
            .unwrap();
        let jobs = store.list_active_jobs(Some(100)).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, jid);
        assert!(store.deactivate_job(jid, Some(100)).unwrap());
        assert!(store.list_active_jobs(Some(100)).unwrap().is_empty());

        assert!(
            store
                .enqueue_telegram_update(1, r#"{"update_id":1}"#)
                .unwrap()
        );
        assert!(
            !store
                .enqueue_telegram_update(1, r#"{"update_id":1}"#)
                .unwrap()
        );
        let item = store.claim_next_telegram_update().unwrap().unwrap();
        assert_eq!(item.update_id, 1);
        store.complete_telegram_update(item.id).unwrap();
        assert!(store.claim_next_telegram_update().unwrap().is_none());
    }
}
