//! Durable GitHub subscription routing & automation work records.

use chrono::Utc;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spear_core::config::Config;
use spear_store::event_store::format_timestamp;
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GitHubAutomationError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubSubscriptionRoute {
    pub principal_id: String,
    pub pr_review_enabled: bool,
    pub issue_triage_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct WorkshopGitHubAutomation {
    conn: Arc<Mutex<Connection>>,
    config: Config,
}

impl WorkshopGitHubAutomation {
    pub fn new(conn: Arc<Mutex<Connection>>, config: Config) -> Self {
        Self { conn, config }
    }

    pub fn routes_for_repository(
        &self,
        repo_full_name: &str,
    ) -> Result<Vec<GitHubSubscriptionRoute>, GitHubAutomationError> {
        let normalized = repo_full_name.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT principal_id, baseline_repos_json, added_repos_json, removed_repos_json, pr_review_enabled, issue_triage_enabled FROM principal_github_subscriptions",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, i64>(5)? != 0,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (principal_id, base_s, add_s, rem_s, pr_rev, triage) = row?;
            let base: Vec<String> = serde_json::from_str(&base_s).unwrap_or_default();
            let add: Vec<String> = serde_json::from_str(&add_s).unwrap_or_default();
            let rem: Vec<String> = serde_json::from_str(&rem_s).unwrap_or_default();
            let removed: std::collections::HashSet<String> = rem
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            let active = base
                .into_iter()
                .chain(add)
                .map(|s| s.trim().to_ascii_lowercase())
                .any(|s| s == normalized && !removed.contains(&s));
            if active {
                out.push(GitHubSubscriptionRoute {
                    principal_id,
                    pr_review_enabled: pr_rev,
                    issue_triage_enabled: triage,
                });
            }
        }
        if out.is_empty()
            && !self.config.github_repo.is_empty()
            && self.config.github_repo.eq_ignore_ascii_case(&normalized)
        {
            out.push(GitHubSubscriptionRoute {
                principal_id: "default".into(),
                pr_review_enabled: true,
                issue_triage_enabled: true,
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_work(
        &self,
        delivery_id: &str,
        kind: &str,
        event_type: &str,
        action: &str,
        repository: &str,
        item_number: i64,
        principal_id: &str,
        execution_channel_id: &str,
        notification_channel_id: &str,
        runtime_profile_id: &str,
        local_repo_path: &str,
        payload_json: &str,
    ) -> Result<bool, GitHubAutomationError> {
        let mut h = Sha256::new();
        h.update(format!("{delivery_id}:{kind}:{principal_id}").as_bytes());
        let work_id = format!("ghw_{}", &hex::encode(h.finalize())[..32]);
        let now = format_timestamp(Utc::now());
        let conn = self.conn.lock().unwrap();
        let changes = conn.execute(
            r#"
            INSERT INTO workshop_github_automation_work (
                work_id, delivery_id, kind, event_type, action, repository, item_number,
                principal_id, execution_channel_id, notification_channel_id, runtime_profile_id,
                local_repo_path, payload_json, status, attempt_count, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pending', 0, ?14, ?14)
            ON CONFLICT(delivery_id, kind, principal_id) DO NOTHING
            "#,
            params![
                work_id,
                delivery_id,
                kind,
                event_type,
                action,
                repository,
                item_number,
                principal_id,
                execution_channel_id,
                notification_channel_id,
                runtime_profile_id,
                local_repo_path,
                payload_json,
                now,
            ],
        )?;
        Ok(changes > 0)
    }
}
