//! Core-owned canonical Workshop scheduler (reminders, recurring agent jobs, condition monitors).

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const RECONCILE_SECONDS: u64 = 5;
pub const CONDITION_MET_PREFIX: &str = "CONDITION_MET:";
pub const CONDITION_NOT_MET: &str = "CONDITION_NOT_MET";

#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    InvalidSchedule(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalScheduledJob {
    pub job_id: i64,
    pub principal_id: String,
    pub channel_id: String,
    pub agent_id: String,
    pub runtime_profile_id: String,
    pub name: String,
    pub job_type: String,
    pub prompt: String,
    pub schedule_type: String,
    pub schedule_data_json: String,
    pub active: bool,
    pub auto_remove: bool,
    pub notify_on_check: bool,
}

pub fn deterministic_firing_id(job_id: &str, occurrence_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(format!("{job_id}:{occurrence_id}").as_bytes());
    let digest = hex::encode(h.finalize());
    format!("fir_{}", &digest[..32])
}

#[derive(Clone)]
pub struct WorkshopScheduler {
    conn: Arc<Mutex<Connection>>,
}

impl WorkshopScheduler {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn recover_interrupted_firings(&self) -> Result<usize, SchedulerError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE workshop_schedule_firings SET status = 'pending', last_error_code = 'process_restarted' WHERE status = 'executing'",
            [],
        )?;
        Ok(n)
    }

    pub fn list_active_jobs(
        &self,
        principal_id: Option<&str>,
    ) -> Result<Vec<CanonicalScheduledJob>, SchedulerError> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(pid) = principal_id {
            let mut stmt = conn.prepare(
                "SELECT id, principal_id, channel_id, agent_id, runtime_profile_id, name, job_type, prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check FROM workshop_scheduled_jobs WHERE active = 1 AND principal_id = ?1 ORDER BY id DESC",
            )?;
            for row in stmt.query_map(params![pid], row_to_scheduled_job)? {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, principal_id, channel_id, agent_id, runtime_profile_id, name, job_type, prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check FROM workshop_scheduled_jobs WHERE active = 1 ORDER BY id DESC",
            )?;
            for row in stmt.query_map([], row_to_scheduled_job)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<CanonicalScheduledJob>, SchedulerError> {
        let Ok(id_num) = job_id.parse::<i64>() else {
            return Ok(None);
        };
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT id, principal_id, channel_id, agent_id, runtime_profile_id, name, job_type, prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check FROM workshop_scheduled_jobs WHERE id = ?1",
                params![id_num],
                row_to_scheduled_job,
            )
            .optional()?)
    }

    pub fn cancel_job(&self, job_id: &str, principal_id: &str) -> Result<bool, SchedulerError> {
        let Ok(id_num) = job_id.parse::<i64>() else {
            return Ok(false);
        };
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE workshop_scheduled_jobs SET active = 0 WHERE id = ?1 AND principal_id = ?2 AND active = 1",
            params![id_num, principal_id],
        )?;
        Ok(n > 0)
    }

    pub fn compute_next_fire(
        schedule_type: &str,
        schedule_data: &serde_json::Value,
        from: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, SchedulerError> {
        match schedule_type {
            "once" => {
                if let Some(at) = schedule_data
                    .get("run_at")
                    .or_else(|| schedule_data.get("at"))
                    .and_then(|v| v.as_str())
                {
                    let dt = chrono::DateTime::parse_from_rfc3339(at)
                        .map(|d| d.with_timezone(&Utc))
                        .map_err(|e| SchedulerError::InvalidSchedule(e.to_string()))?;
                    Ok(Some(dt))
                } else if let Some(secs) =
                    schedule_data.get("delay_seconds").and_then(|v| v.as_i64())
                {
                    Ok(Some(from + Duration::seconds(secs.max(1))))
                } else {
                    Err(SchedulerError::InvalidSchedule(
                        "once job requires run_at or delay_seconds".into(),
                    ))
                }
            }
            "interval" => {
                let secs = schedule_data
                    .get("seconds")
                    .and_then(|v| v.as_i64())
                    .or_else(|| {
                        schedule_data
                            .get("minutes")
                            .and_then(|v| v.as_i64())
                            .map(|m| m * 60)
                    })
                    .or_else(|| {
                        schedule_data
                            .get("hours")
                            .and_then(|v| v.as_i64())
                            .map(|h| h * 3600)
                    })
                    .unwrap_or(3600)
                    .max(1);
                Ok(Some(from + Duration::seconds(secs)))
            }
            "daily" => {
                let hour = schedule_data
                    .get("hour")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(9)
                    .min(23) as u32;
                let minute = schedule_data
                    .get("minute")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(59) as u32;
                let today_target = from
                    .date_naive()
                    .and_hms_opt(hour, minute, 0)
                    .unwrap()
                    .and_utc();
                if today_target > from {
                    Ok(Some(today_target))
                } else {
                    Ok(Some(today_target + Duration::days(1)))
                }
            }
            other => Err(SchedulerError::InvalidSchedule(format!(
                "Unsupported schedule_type: {other}"
            ))),
        }
    }
}

fn row_to_scheduled_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<CanonicalScheduledJob> {
    Ok(CanonicalScheduledJob {
        job_id: r.get(0)?,
        principal_id: r.get(1)?,
        channel_id: r.get(2)?,
        agent_id: r.get(3)?,
        runtime_profile_id: r.get(4)?,
        name: r.get(5)?,
        job_type: r.get(6)?,
        prompt: r.get(7)?,
        schedule_type: r.get(8)?,
        schedule_data_json: r.get(9)?,
        active: r.get::<_, i64>(10)? != 0,
        auto_remove: r.get::<_, i64>(11)? != 0,
        notify_on_check: r.get::<_, i64>(12)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spear_store::event_store::WorkshopEventStore;
    use tempfile::tempdir;

    #[test]
    fn compute_next_fire_and_cancel_job() {
        let now = Utc::now();
        let once = WorkshopScheduler::compute_next_fire(
            "once",
            &serde_json::json!({"delay_seconds": 30}),
            now,
        )
        .unwrap()
        .unwrap();
        assert!(once > now);

        let interval = WorkshopScheduler::compute_next_fire(
            "interval",
            &serde_json::json!({"minutes": 15}),
            now,
        )
        .unwrap()
        .unwrap();
        assert_eq!((interval - now).num_seconds(), 900);

        let firing_id = deterministic_firing_id("job_1", "occ_1");
        assert!(firing_id.starts_with("fir_"));
        assert_eq!(firing_id, deterministic_firing_id("job_1", "occ_1"));

        let dir = tempdir().unwrap();
        let store = WorkshopEventStore::open(&dir.path().join("spear.db")).unwrap();
        let sched = WorkshopScheduler::new(store.connection().clone());
        assert_eq!(sched.list_active_jobs(None).unwrap().len(), 0);
        assert_eq!(sched.recover_interrupted_firings().unwrap(), 0);
    }
}
