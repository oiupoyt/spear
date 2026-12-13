//! Durable delivery outbox, authority epochs, and atomic fragment progress.

use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use spear_core::domain::{DeliveryAttemptId, DeliveryAuthorityEpochId, DeliveryId};
use spear_store::event_store::{EventStoreError, format_timestamp, parse_timestamp};
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const MAX_LEASE_MINUTES: i64 = 5;
pub const DEFAULT_MAX_ATTEMPTS: i64 = 5;
pub const MAX_ATTEMPTS_LIMIT: i64 = 20;

#[derive(Debug, Error)]
pub enum DeliveryError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Store error: {0}")]
    Store(#[from] EventStoreError),
    #[error("{0}")]
    Policy(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxItem {
    pub id: String,
    pub workshop_id: String,
    pub channel_id: String,
    pub channel_binding_id: String,
    pub message_id: String,
    pub transport: String,
    pub mode: String,
    pub purpose: String,
    pub execution_contract: String,
    pub attempt_count: i64,
    pub max_attempts: i64,
    pub lease_id: String,
    pub attempt_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxFragment {
    pub fragment_index: i64,
    pub fragment_count: i64,
    pub body: String,
    pub status: String,
    pub operation: String,
    pub target_external_message_id: Option<String>,
}

pub fn retry_delay_seconds(attempt_number: i64) -> i64 {
    let exp = (attempt_number.saturating_sub(1)).clamp(0, 10) as u32;
    (5i64.saturating_mul(2i64.pow(exp))).min(300)
}

#[derive(Clone)]
pub struct DeliveryOutbox {
    conn: Arc<Mutex<Connection>>,
}

impl DeliveryOutbox {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn ensure_active_epoch(&self) -> Result<String, DeliveryError> {
        let conn = self.conn.lock().unwrap();
        if let Some(existing) = conn
            .query_row(
                "SELECT id FROM delivery_authority_epochs WHERE lane = 'conversation_streaming_finalization' AND status = 'active' LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(existing);
        }
        let id = DeliveryAuthorityEpochId::new().to_string();
        let now = format_timestamp(Utc::now());
        conn.execute(
            "INSERT INTO delivery_authority_epochs (id, lane, status, activated_at) VALUES (?1, 'conversation_streaming_finalization', 'active', ?2)",
            params![id, now],
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        workshop_id: &str,
        channel_id: &str,
        channel_binding_id: &str,
        message_id: &str,
        transport: &str,
        mode: &str,
        purpose: &str,
        execution_contract: &str,
        requested_event_position: i64,
        fragments: &[String],
        authority_epoch_id: Option<&str>,
    ) -> Result<String, DeliveryError> {
        let delivery_id = DeliveryId::new().to_string();
        let now = format_timestamp(Utc::now());
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            r#"
            INSERT INTO delivery_outbox (
                id, workshop_id, channel_id, channel_binding_id, message_id, transport, mode,
                status, max_attempts, attempt_count, available_at, requested_event_position,
                created_at, updated_at, purpose, execution_contract, authority_epoch_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, 0, ?9, ?10, ?9, ?9, ?11, ?12, ?13)
            ON CONFLICT(message_id, channel_binding_id, mode) DO NOTHING
            "#,
            params![
                delivery_id,
                workshop_id,
                channel_id,
                channel_binding_id,
                message_id,
                transport,
                mode,
                DEFAULT_MAX_ATTEMPTS,
                now,
                requested_event_position,
                purpose,
                execution_contract,
                authority_epoch_id,
            ],
        )?;
        if tx.changes() > 0 {
            let count = fragments.len().max(1) as i64;
            for (idx, body) in fragments.iter().enumerate() {
                tx.execute(
                    r#"
                    INSERT INTO delivery_fragments (
                        delivery_id, fragment_index, fragment_count, body, status, created_at, updated_at, operation
                    ) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5, 'send')
                    "#,
                    params![delivery_id, idx as i64, count, body, now],
                )?;
            }
        }
        tx.commit()?;
        Ok(delivery_id)
    }

    pub fn recover_expired_leases(&self) -> Result<usize, DeliveryError> {
        let now = format_timestamp(Utc::now());
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let expired: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM delivery_outbox WHERE status = 'leased' AND lease_expires_at <= ?1",
            )?;
            let rows = stmt.query_map(params![now], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut count = 0usize;
        for id in expired {
            // If any fragment was caught in 'sending' or 'uncertain', fail permanently (no double-send)
            let uncertain_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM delivery_fragments WHERE delivery_id = ?1 AND status IN ('sending', 'uncertain')",
                params![id],
                |r| r.get(0),
            )?;
            if uncertain_count > 0 {
                tx.execute(
                    "UPDATE delivery_fragments SET status = 'uncertain', updated_at = ?1 WHERE delivery_id = ?2 AND status = 'sending'",
                    params![now, id],
                )?;
                tx.execute(
                    "UPDATE delivery_outbox SET status = 'failed', lease_id = NULL, lease_owner = NULL, lease_expires_at = NULL, last_error_code = 'delivery_effect_uncertain', completed_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, id],
                )?;
            } else {
                tx.execute(
                    "UPDATE delivery_outbox SET status = 'retry_wait', lease_id = NULL, lease_owner = NULL, lease_expires_at = NULL, available_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, id],
                )?;
            }
            count += 1;
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn claim_next(
        &self,
        worker_id: &str,
        transport_filter: Option<&str>,
    ) -> Result<Option<(OutboxItem, Vec<OutboxFragment>)>, DeliveryError> {
        let now = Utc::now();
        let now_s = format_timestamp(now);
        let lease_exp = format_timestamp(now + Duration::minutes(MAX_LEASE_MINUTES));
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let sql = if transport_filter.is_some() {
            r#"
            SELECT id, workshop_id, channel_id, channel_binding_id, message_id, transport, mode,
                   purpose, execution_contract, attempt_count, max_attempts
            FROM delivery_outbox o
            WHERE o.status IN ('pending', 'retry_wait')
              AND o.available_at <= ?1
              AND o.transport = ?2
              AND NOT EXISTS (
                  SELECT 1 FROM delivery_outbox p
                  WHERE p.channel_binding_id = o.channel_binding_id
                    AND p.purpose = o.purpose
                    AND p.requested_event_position < o.requested_event_position
                    AND p.status NOT IN ('succeeded', 'failed')
              )
            ORDER BY o.requested_event_position LIMIT 1
            "#
        } else {
            r#"
            SELECT id, workshop_id, channel_id, channel_binding_id, message_id, transport, mode,
                   purpose, execution_contract, attempt_count, max_attempts
            FROM delivery_outbox o
            WHERE o.status IN ('pending', 'retry_wait')
              AND o.available_at <= ?1
              AND NOT EXISTS (
                  SELECT 1 FROM delivery_outbox p
                  WHERE p.channel_binding_id = o.channel_binding_id
                    AND p.purpose = o.purpose
                    AND p.requested_event_position < o.requested_event_position
                    AND p.status NOT IN ('succeeded', 'failed')
              )
            ORDER BY o.requested_event_position LIMIT 1
            "#
        };

        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
        )> = if let Some(tr) = transport_filter {
            tx.query_row(sql, params![now_s, tr], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                ))
            })
            .optional()?
        } else {
            tx.query_row(sql, params![now_s], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                ))
            })
            .optional()?
        };

        let Some((
            id,
            workshop_id,
            channel_id,
            channel_binding_id,
            message_id,
            transport,
            mode,
            purpose,
            execution_contract,
            attempt_count,
            max_attempts,
        )) = row
        else {
            tx.commit()?;
            return Ok(None);
        };

        let new_attempt = attempt_count + 1;
        let lease_id = format!("lease_{}", uuid::Uuid::new_v4().simple());
        let attempt_id = DeliveryAttemptId::new().to_string();

        tx.execute(
            "UPDATE delivery_outbox SET status = 'leased', attempt_count = ?1, lease_id = ?2, lease_owner = ?3, lease_expires_at = ?4, updated_at = ?5 WHERE id = ?6",
            params![new_attempt, lease_id, worker_id, lease_exp, now_s, id],
        )?;
        tx.execute(
            "INSERT INTO delivery_attempts (id, delivery_id, attempt_number, worker_id, started_at, lease_expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![attempt_id, id, new_attempt, worker_id, now_s, lease_exp],
        )?;

        let mut fstmt = tx.prepare(
            "SELECT fragment_index, fragment_count, body, status, operation, target_external_message_id FROM delivery_fragments WHERE delivery_id = ?1 ORDER BY fragment_index",
        )?;
        let frags = fstmt
            .query_map(params![id], |r| {
                Ok(OutboxFragment {
                    fragment_index: r.get(0)?,
                    fragment_count: r.get(1)?,
                    body: r.get(2)?,
                    status: r.get(3)?,
                    operation: r.get(4)?,
                    target_external_message_id: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(fstmt);
        tx.commit()?;

        Ok(Some((
            OutboxItem {
                id,
                workshop_id,
                channel_id,
                channel_binding_id,
                message_id,
                transport,
                mode,
                purpose,
                execution_contract,
                attempt_count: new_attempt,
                max_attempts,
                lease_id,
                attempt_id,
            },
            frags,
        )))
    }

    pub fn mark_fragment_sending(
        &self,
        delivery_id: &str,
        fragment_index: i64,
        attempt_id: &str,
    ) -> Result<(), DeliveryError> {
        let now = format_timestamp(Utc::now());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE delivery_fragments SET status = 'sending', attempt_id = ?1, updated_at = ?2 WHERE delivery_id = ?3 AND fragment_index = ?4",
            params![attempt_id, now, delivery_id, fragment_index],
        )?;
        Ok(())
    }

    pub fn mark_fragment_sent(
        &self,
        delivery_id: &str,
        fragment_index: i64,
        external_message_id: &str,
    ) -> Result<(), DeliveryError> {
        let now = format_timestamp(Utc::now());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE delivery_fragments SET status = 'sent', external_message_id = ?1, sent_at = ?2, updated_at = ?2 WHERE delivery_id = ?3 AND fragment_index = ?4",
            params![external_message_id, now, delivery_id, fragment_index],
        )?;
        Ok(())
    }

    pub fn complete_succeeded(&self, item: &OutboxItem) -> Result<(), DeliveryError> {
        let now = format_timestamp(Utc::now());
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE delivery_outbox SET status = 'succeeded', lease_id = NULL, lease_owner = NULL, lease_expires_at = NULL, completed_at = ?1, updated_at = ?1 WHERE id = ?2 AND lease_id = ?3",
            params![now, item.id, item.lease_id],
        )?;
        tx.execute(
            "UPDATE delivery_attempts SET completed_at = ?1, outcome = 'succeeded' WHERE id = ?2",
            params![now, item.attempt_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn fail_or_retry(
        &self,
        item: &OutboxItem,
        error_code: &str,
        min_retry_seconds: Option<i64>,
    ) -> Result<(), DeliveryError> {
        let now = Utc::now();
        let now_s = format_timestamp(now);
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        if item.attempt_count >= item.max_attempts {
            tx.execute(
                "UPDATE delivery_outbox SET status = 'failed', lease_id = NULL, lease_owner = NULL, lease_expires_at = NULL, last_error_code = ?1, completed_at = ?2, updated_at = ?2 WHERE id = ?3",
                params![error_code, now_s, item.id],
            )?;
            tx.execute(
                "UPDATE delivery_attempts SET completed_at = ?1, outcome = 'failed', error_code = ?2 WHERE id = ?3",
                params![now_s, error_code, item.attempt_id],
            )?;
        } else {
            let delay = retry_delay_seconds(item.attempt_count).max(min_retry_seconds.unwrap_or(0));
            let avail = format_timestamp(now + Duration::seconds(delay));
            tx.execute(
                "UPDATE delivery_outbox SET status = 'retry_wait', lease_id = NULL, lease_owner = NULL, lease_expires_at = NULL, available_at = ?1, last_error_code = ?2, updated_at = ?3 WHERE id = ?4",
                params![avail, error_code, now_s, item.id],
            )?;
            tx.execute(
                "UPDATE delivery_attempts SET completed_at = ?1, outcome = 'retry_scheduled', error_code = ?2 WHERE id = ?3",
                params![now_s, error_code, item.attempt_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

pub fn is_timestamp_due(ts: &str) -> bool {
    parse_timestamp(ts).is_ok_and(|dt| dt <= Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use spear_core::domain::{
        AnyOpaqueId, ChannelBindingId, ChannelId, EventEnvelope, MessageId, OpaqueId,
        WorkshopEventType, WorkshopId,
    };
    use spear_store::event_store::WorkshopEventStore;
    use spear_store::projection::CanonicalConversationProjection;
    use tempfile::tempdir;

    #[test]
    fn outbox_enqueue_claim_retry_and_complete() {
        let dir = tempdir().unwrap();
        let store = WorkshopEventStore::open(&dir.path().join("spear.db")).unwrap();
        let wsp = WorkshopId::new();
        let chn = ChannelId::new();
        let cbd = ChannelBindingId::new();
        let msg = MessageId::new();
        let now = Utc::now();

        store
            .append(
                &EventEnvelope::create(
                    WorkshopEventType::WorkshopCreated.as_str(),
                    1,
                    wsp.clone(),
                    "workshop",
                    AnyOpaqueId::from(&wsp),
                    now,
                    serde_json::json!({"name": "Spear"}),
                    None,
                    None,
                    Some("w".into()),
                    None,
                )
                .unwrap(),
            )
            .unwrap();
        store
            .rebuild_projection(&CanonicalConversationProjection)
            .unwrap();
        {
            let conn = store.connection().lock().unwrap();
            let now_s = format_timestamp(now);
            conn.execute(
                "INSERT INTO channels (id, workshop_id, kind, name, created_at) VALUES (?1, ?2, 'group', 'General', ?3)",
                params![chn.as_str(), wsp.as_str(), now_s],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO channel_bindings (id, channel_id, transport, external_channel_id, created_at) VALUES (?1, ?2, 'telegram', '12345', ?3)",
                params![cbd.as_str(), chn.as_str(), now_s],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO principals (id, kind, display_name, created_at) VALUES ('prn_test123456', 'human', 'Alice', ?1)",
                params![now_s],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (id, channel_id, author_principal_id, body, created_event_position, created_at) VALUES (?1, ?2, 'prn_test123456', 'hello', 1, ?3)",
                params![msg.as_str(), chn.as_str(), now_s],
            )
            .unwrap();
        }

        let outbox = DeliveryOutbox::new(store.connection().clone());
        let epoch = outbox.ensure_active_epoch().unwrap();
        assert_eq!(outbox.ensure_active_epoch().unwrap(), epoch);

        let dlv_id = outbox
            .enqueue(
                wsp.as_str(),
                chn.as_str(),
                cbd.as_str(),
                msg.as_str(),
                "telegram",
                "final",
                "conversation_reply",
                "send_fragments",
                1,
                &["Part 1".into(), "Part 2".into()],
                Some(&epoch),
            )
            .unwrap();
        let (claimed, frags) = outbox
            .claim_next("worker-1", Some("telegram"))
            .unwrap()
            .expect("should claim item");
        assert_eq!(claimed.id, dlv_id);
        assert_eq!(frags.len(), 2);

        outbox
            .fail_or_retry(&claimed, "temporary", Some(1))
            .unwrap();
        {
            let conn = store.connection().lock().unwrap();
            conn.execute(
                "UPDATE delivery_outbox SET available_at = '2000-01-01T00:00:00.000000Z' WHERE id = ?1",
                params![dlv_id],
            )
            .unwrap();
        }
        let (claimed2, _) = outbox
            .claim_next("worker-1", Some("telegram"))
            .unwrap()
            .unwrap();
        assert_eq!(claimed2.attempt_count, 2);
        outbox.complete_succeeded(&claimed2).unwrap();
        assert!(
            outbox
                .claim_next("worker-1", Some("telegram"))
                .unwrap()
                .is_none()
        );
    }
}
