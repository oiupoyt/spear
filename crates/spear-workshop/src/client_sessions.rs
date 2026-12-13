//! Durable, revocable authentication sessions and single-use enrollment grants for Workshop clients.

use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spear_core::domain::{ClientSessionId, DeviceId, EnrollmentGrantId, OpaqueId, PrincipalId};
use spear_store::event_store::{format_timestamp, parse_timestamp};
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const TOKEN_PREFIX: &str = "spear_ws_v1";
pub const ENROLLMENT_TOKEN_PREFIX: &str = "spear_ws_enroll_v1";
pub const MAX_TOKEN_LENGTH: usize = 512;
pub const DEFAULT_SESSION_LIFETIME_DAYS: i64 = 30;
pub const MAX_SESSION_LIFETIME_DAYS: i64 = 90;
pub const SESSION_RENEWAL_STEP_DAYS: i64 = 1;
pub const DEFAULT_ENROLLMENT_LIFETIME_MINUTES: i64 = 10;
pub const MAX_ENROLLMENT_LIFETIME_MINUTES: i64 = 60;

#[derive(Debug, Error)]
pub enum ClientSessionError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Domain error: {0}")]
    Domain(#[from] spear_core::domain::DomainError),
    #[error("Authentication failed: {0}")]
    Unauthorized(String),
    #[error("Enrollment grant unavailable: {0}")]
    EnrollmentUnavailable(String),
    #[error("{0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedClientDevice {
    pub device_id: String,
    pub principal_id: String,
    pub display_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedClientSession {
    pub session_id: String,
    pub device_id: String,
    pub principal_id: String,
    pub token: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedClientSession {
    pub session_id: String,
    pub device_id: String,
    pub principal_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedEnrollmentGrant {
    pub grant_id: String,
    pub principal_id: String,
    pub token: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemedClient {
    pub device: TrackedClientDevice,
    pub session: IssuedClientSession,
}

fn token_secret() -> String {
    use base64::Engine;
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

pub fn hash_token(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    hex::encode(h.finalize())
}

#[derive(Clone)]
pub struct WorkshopClientSessions {
    conn: Arc<Mutex<Connection>>,
}

impl WorkshopClientSessions {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn issue_enrollment_grant(
        &self,
        principal_id: &PrincipalId,
        lifetime_minutes: Option<i64>,
    ) -> Result<IssuedEnrollmentGrant, ClientSessionError> {
        let mins = lifetime_minutes
            .unwrap_or(DEFAULT_ENROLLMENT_LIFETIME_MINUTES)
            .clamp(1, MAX_ENROLLMENT_LIFETIME_MINUTES);
        let now = Utc::now();
        let expires_at = now + Duration::minutes(mins);
        let grant_id = EnrollmentGrantId::new();
        let secret = token_secret();
        let token = format!("{ENROLLMENT_TOKEN_PREFIX}.{}.{secret}", grant_id.as_str());
        let token_hash = hash_token(&token);

        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO workshop_client_enrollment_grants
                (id, principal_id, token_hash, created_at, expires_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![
                grant_id.as_str(),
                principal_id.as_str(),
                token_hash,
                format_timestamp(now),
                format_timestamp(expires_at),
            ],
        )?;
        Ok(IssuedEnrollmentGrant {
            grant_id: grant_id.to_string(),
            principal_id: principal_id.to_string(),
            token,
            expires_at: format_timestamp(expires_at),
        })
    }

    pub fn redeem_enrollment_grant(
        &self,
        token: &str,
        device_display_name: &str,
    ) -> Result<RedeemedClient, ClientSessionError> {
        let trimmed_name = device_display_name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > 200 {
            return Err(ClientSessionError::Validation(
                "device_display_name must be 1..=200 characters".into(),
            ));
        }
        if token.is_empty()
            || token.len() > MAX_TOKEN_LENGTH
            || !token.starts_with(&format!("{ENROLLMENT_TOKEN_PREFIX}."))
        {
            return Err(ClientSessionError::EnrollmentUnavailable(
                "Invalid enrollment token format".into(),
            ));
        }
        let token_hash = hash_token(token);
        let now = Utc::now();
        let now_str = format_timestamp(now);
        let session_expires = now + Duration::days(DEFAULT_SESSION_LIFETIME_DAYS);
        let session_expires_str = format_timestamp(session_expires);

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String, Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT id, principal_id, expires_at, redeemed_at, revoked_at FROM workshop_client_enrollment_grants WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((grant_id, principal_id, expires_str, redeemed_at, revoked_at)) = row else {
            return Err(ClientSessionError::EnrollmentUnavailable(
                "Enrollment token not found".into(),
            ));
        };
        if redeemed_at.is_some() || revoked_at.is_some() {
            return Err(ClientSessionError::EnrollmentUnavailable(
                "Enrollment token already redeemed or revoked".into(),
            ));
        }
        let exp_dt: DateTime<Utc> = parse_timestamp(&expires_str)
            .map_err(|e| ClientSessionError::EnrollmentUnavailable(e.to_string()))?;
        if exp_dt <= now {
            return Err(ClientSessionError::EnrollmentUnavailable(
                "Enrollment token expired".into(),
            ));
        }

        let device_id = DeviceId::new();
        let session_id = ClientSessionId::new();
        let sess_secret = token_secret();
        let session_token = format!("{TOKEN_PREFIX}.{}.{sess_secret}", session_id.as_str());
        let session_token_hash = hash_token(&session_token);

        tx.execute(
            "INSERT INTO workshop_client_devices (id, principal_id, display_name, created_at, last_seen_at) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![device_id.as_str(), principal_id, trimmed_name, now_str],
        )?;
        tx.execute(
            "INSERT INTO workshop_client_sessions (id, device_id, principal_id, token_hash, created_at, expires_at, last_seen_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?5)",
            params![
                session_id.as_str(),
                device_id.as_str(),
                principal_id,
                session_token_hash,
                now_str,
                session_expires_str
            ],
        )?;
        tx.execute(
            "UPDATE workshop_client_enrollment_grants SET redeemed_at = ?1, device_id = ?2, session_id = ?3 WHERE id = ?4",
            params![now_str, device_id.as_str(), session_id.as_str(), grant_id],
        )?;
        tx.commit()?;

        Ok(RedeemedClient {
            device: TrackedClientDevice {
                device_id: device_id.to_string(),
                principal_id: principal_id.clone(),
                display_name: trimmed_name.to_string(),
                created_at: now_str,
            },
            session: IssuedClientSession {
                session_id: session_id.to_string(),
                device_id: device_id.to_string(),
                principal_id,
                token: session_token,
                expires_at: session_expires_str,
            },
        })
    }

    pub fn authenticate_token(
        &self,
        token: &str,
    ) -> Result<AuthenticatedClientSession, ClientSessionError> {
        if token.is_empty()
            || token.len() > MAX_TOKEN_LENGTH
            || !token.starts_with(&format!("{TOKEN_PREFIX}."))
        {
            return Err(ClientSessionError::Unauthorized(
                "Invalid session token".into(),
            ));
        }
        let token_hash = hash_token(token);
        let now = Utc::now();
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String, String, Option<String>, Option<String>)> = conn
            .query_row(
                r#"
                SELECT s.id, s.device_id, s.principal_id, s.expires_at, s.revoked_at, d.revoked_at
                FROM workshop_client_sessions s
                JOIN workshop_client_devices d ON d.id = s.device_id AND d.principal_id = s.principal_id
                WHERE s.token_hash = ?1
                "#,
                params![token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((session_id, device_id, principal_id, expires_str, s_revoked, d_revoked)) = row
        else {
            return Err(ClientSessionError::Unauthorized("Session not found".into()));
        };
        if s_revoked.is_some() || d_revoked.is_some() {
            return Err(ClientSessionError::Unauthorized(
                "Session or device revoked".into(),
            ));
        }
        let exp_dt = parse_timestamp(&expires_str)
            .map_err(|_| ClientSessionError::Unauthorized("Invalid session expiry".into()))?;
        if exp_dt <= now {
            return Err(ClientSessionError::Unauthorized("Session expired".into()));
        }

        let target_expiry = now + Duration::days(DEFAULT_SESSION_LIFETIME_DAYS);
        if target_expiry - exp_dt >= Duration::days(SESSION_RENEWAL_STEP_DAYS) {
            let now_s = format_timestamp(now);
            let exp_s = format_timestamp(target_expiry);
            let _ = conn.execute(
                "UPDATE workshop_client_sessions SET expires_at = ?1, last_seen_at = ?2 WHERE id = ?3",
                params![exp_s, now_s, session_id],
            );
            let _ = conn.execute(
                "UPDATE workshop_client_devices SET last_seen_at = ?1 WHERE id = ?2",
                params![now_s, device_id],
            );
        }

        Ok(AuthenticatedClientSession {
            session_id,
            device_id,
            principal_id,
        })
    }

    pub fn revoke_device(
        &self,
        principal_id: &str,
        device_id: &str,
    ) -> Result<bool, ClientSessionError> {
        let now_s = format_timestamp(Utc::now());
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE workshop_client_devices SET revoked_at = ?1 WHERE id = ?2 AND principal_id = ?3 AND revoked_at IS NULL",
            params![now_s, device_id, principal_id],
        )?;
        let _ = conn.execute(
            "UPDATE workshop_client_sessions SET revoked_at = ?1 WHERE device_id = ?2 AND principal_id = ?3 AND revoked_at IS NULL",
            params![now_s, device_id, principal_id],
        );
        Ok(n > 0)
    }

    pub fn revoke_enrollment_grant(
        &self,
        principal_id: &str,
        grant_id: &str,
    ) -> Result<bool, ClientSessionError> {
        let now_s = format_timestamp(Utc::now());
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE workshop_client_enrollment_grants SET revoked_at = ?1 WHERE id = ?2 AND principal_id = ?3 AND revoked_at IS NULL AND redeemed_at IS NULL",
            params![now_s, grant_id, principal_id],
        )?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spear_core::domain::{AnyOpaqueId, EventEnvelope, WorkshopEventType, WorkshopId};
    use spear_store::event_store::WorkshopEventStore;
    use spear_store::projection::CanonicalConversationProjection;
    use tempfile::NamedTempFile;

    #[test]
    fn enrollment_redeem_authenticate_and_revoke() {
        let f = NamedTempFile::new().unwrap();
        let store = WorkshopEventStore::open(f.path()).unwrap();
        let wsp = WorkshopId::new();
        let prn = PrincipalId::new();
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
            .append(
                &EventEnvelope::create(
                    WorkshopEventType::PrincipalCreated.as_str(),
                    2,
                    wsp,
                    "principal",
                    AnyOpaqueId::from(&prn),
                    now,
                    serde_json::json!({"kind": "human", "display_name": "Alice", "handle": "alice"}),
                    None,
                    None,
                    Some("p".into()),
                    None,
                )
                .unwrap(),
            )
            .unwrap();
        store
            .rebuild_projection(&CanonicalConversationProjection)
            .unwrap();

        let mgr = WorkshopClientSessions::new(store.connection().clone());
        let grant = mgr.issue_enrollment_grant(&prn, None).unwrap();
        assert!(grant.token.starts_with(ENROLLMENT_TOKEN_PREFIX));
        let redeemed = mgr
            .redeem_enrollment_grant(&grant.token, "Alice Laptop")
            .unwrap();
        assert!(redeemed.session.token.starts_with(TOKEN_PREFIX));
        // Single-use
        assert!(mgr.redeem_enrollment_grant(&grant.token, "Replay").is_err());

        let auth = mgr.authenticate_token(&redeemed.session.token).unwrap();
        assert_eq!(auth.principal_id, prn.as_str());

        assert!(
            mgr.revoke_device(prn.as_str(), &redeemed.device.device_id)
                .unwrap()
        );
        assert!(mgr.authenticate_token(&redeemed.session.token).is_err());
    }
}
