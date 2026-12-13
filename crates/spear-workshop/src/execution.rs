//! Workshop RunExecutionAuthority (fenced leases), ExecutionCoordinator, RunTraces, and AgentDelegation.

use chrono::{Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use spear_backends::backend::{
    AgentRuntimeIdentity, PromptInput, StreamEvent, TurnContextInput, assemble_turn_context,
};
use spear_backends::pool::{BackendSelection, RuntimePoolKey, SubprocessPool};
use spear_core::config::Config;
use spear_core::domain::{
    AgentId, AnyOpaqueId, ChannelId, EventEnvelope, MessageId, OpaqueId, PrincipalId, RunAttemptId,
    RunExecutionOwnerId, RunId, WorkshopEventType, WorkshopId,
};
use spear_core::internal_api::{InternalAPIAuth, InternalAPIExecutionContext};
use spear_store::event_store::{
    EventStoreError, WorkshopEventStore, format_timestamp, parse_timestamp,
};
use spear_store::projection::CanonicalConversationProjection;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use thiserror::Error;
use tokio::sync::{Mutex, broadcast, mpsc};

pub const MAX_LEASE_MINUTES: i64 = 5;
pub const DELEGATION_MAX_DEPTH: usize = 3;
pub const DELEGATION_MAX_FAN_OUT: usize = 3;
pub const DELEGATION_MAX_TURNS_PER_PAIR: usize = 4;
pub const DELEGATION_MAX_TOTAL_RUNS: usize = 12;
pub const DELEGATION_MAX_ELAPSED_MINUTES: i64 = 10;

#[derive(Debug, Error)]
pub enum ExecutionError {
    #[error("Store error: {0}")]
    Store(#[from] EventStoreError),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Domain error: {0}")]
    Domain(#[from] spear_core::domain::DomainError),
    #[error("Backend error: {0}")]
    Backend(#[from] spear_backends::backend::BackendError),
    #[error("{0}")]
    Policy(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunBroadcastEvent {
    pub channel_id: String,
    pub event_name: String,
    pub event_position: Option<i64>,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantedAttempt {
    pub attempt_id: RunAttemptId,
    pub run_id: RunId,
    pub attempt_sequence: i64,
    pub fence_token: i64,
    pub owner_id: RunExecutionOwnerId,
    pub lease_expires_at: String,
}

#[derive(Clone)]
pub struct ExecutionCoordinator {
    store: WorkshopEventStore,
    pool: SubprocessPool,
    config: Config,
    internal_auth: Arc<StdMutex<InternalAPIAuth>>,
    lanes: Arc<Mutex<HashMap<(String, String), Arc<Mutex<()>>>>>,
    broadcaster: broadcast::Sender<RunBroadcastEvent>,
    active_cancellations: Arc<StdMutex<HashMap<String, RuntimePoolKey>>>,
}

impl ExecutionCoordinator {
    pub fn new(
        store: WorkshopEventStore,
        pool: SubprocessPool,
        config: Config,
        internal_auth: Arc<StdMutex<InternalAPIAuth>>,
    ) -> Self {
        let (broadcaster, _) = broadcast::channel(512);
        Self {
            store,
            pool,
            config,
            internal_auth,
            lanes: Arc::new(Mutex::new(HashMap::new())),
            broadcaster,
            active_cancellations: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RunBroadcastEvent> {
        self.broadcaster.subscribe()
    }

    pub fn emit_event(&self, ev: RunBroadcastEvent) {
        let _ = self.broadcaster.send(ev);
    }

    async fn lane_lock(&self, channel_id: &str, agent_id: &str) -> Arc<Mutex<()>> {
        let mut guard = self.lanes.lock().await;
        guard
            .entry((channel_id.to_string(), agent_id.to_string()))
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Crash recovery on startup: expire `granted` and interrupt `started` attempts.
    pub fn recover_expired(&self) -> Result<usize, ExecutionError> {
        let now = Utc::now();
        let now_str = format_timestamp(now);
        let stale: Vec<(String, String, String)> = {
            let conn = self.store.connection().lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT ra.id, ra.run_id, r.workshop_id FROM run_attempts ra JOIN runs r ON r.id = ra.run_id WHERE ra.status IN ('granted', 'started')",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut recovered = 0usize;
        for (attempt_id_s, run_id_s, wsp_s) in stale {
            let wsp = WorkshopId::parse(&wsp_s)?;
            let attempt_id = RunAttemptId::parse(&attempt_id_s)?;
            let run_id = RunId::parse(&run_id_s)?;
            let env_att = EventEnvelope::create(
                WorkshopEventType::RunAttemptInterrupted.as_str(),
                1,
                wsp.clone(),
                "run_attempt",
                AnyOpaqueId::from(&attempt_id),
                now,
                serde_json::json!({"terminal_code": "execution_interrupted"}),
                None,
                None,
                Some(format!("recover:{attempt_id_s}:{now_str}")),
                None,
            )?;
            let _ = self.store.append(&env_att)?;

            let env_run = EventEnvelope::create(
                WorkshopEventType::RunFailed.as_str(),
                1,
                wsp,
                "run",
                AnyOpaqueId::from(&run_id),
                now,
                serde_json::json!({"terminal_code": "execution_interrupted"}),
                None,
                None,
                Some(format!("recover-run:{run_id_s}:{now_str}")),
                None,
            )?;
            let _ = self.store.append(&env_run)?;
            recovered += 1;
        }
        if recovered > 0 {
            self.store
                .project_pending(&CanonicalConversationProjection)?;
        }
        Ok(recovered)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn accept_run(
        &self,
        workshop_id: &WorkshopId,
        channel_id: &ChannelId,
        requested_by: &PrincipalId,
        agent_id: &AgentId,
        inbound_message_id: &MessageId,
        idempotency_key: &str,
        parent_run_id: Option<&RunId>,
        delegation_id: Option<&str>,
    ) -> Result<RunId, ExecutionError> {
        let run_id = RunId::new();
        let now = Utc::now();
        let mut payload = serde_json::json!({
            "channel_id": channel_id.as_str(),
            "requested_by_principal_id": requested_by.as_str(),
            "agent_id": agent_id.as_str(),
            "inbound_message_id": inbound_message_id.as_str(),
            "run_kind": "respond"
        });
        if let Some(p) = parent_run_id {
            payload["parent_run_id"] = serde_json::Value::String(p.to_string());
        }
        if let Some(d) = delegation_id {
            payload["delegation_id"] = serde_json::Value::String(d.to_string());
        }
        let env = EventEnvelope::create(
            WorkshopEventType::RunAccepted.as_str(),
            1,
            workshop_id.clone(),
            "run",
            AnyOpaqueId::from(&run_id),
            now,
            payload,
            None,
            Some(requested_by.clone()),
            Some(idempotency_key.to_string()),
            None,
        )?;
        let res = self.store.append(&env)?;
        self.store
            .project_pending(&CanonicalConversationProjection)?;
        let actual_id = RunId::parse(res.event.envelope.aggregate_id.as_str())?;
        self.emit_event(RunBroadcastEvent {
            channel_id: channel_id.to_string(),
            event_name: "run.lifecycle.changed".into(),
            event_position: Some(res.event.position),
            payload: serde_json::json!({"runId": actual_id.as_str(), "status": "accepted"}),
        });
        Ok(actual_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_run(
        &self,
        workshop_id: WorkshopId,
        channel_id: ChannelId,
        requested_by: PrincipalId,
        agent_id: AgentId,
        run_id: RunId,
        runtime_profile_id: spear_core::domain::RuntimeProfileId,
        selection: BackendSelection,
        user_prompt: String,
        os_user: Option<String>,
        private_context: bool,
    ) -> Result<String, ExecutionError> {
        let lock = self.lane_lock(channel_id.as_str(), agent_id.as_str()).await;
        let _lane_guard = lock.lock().await;

        let now = Utc::now();
        let attempt_id = RunAttemptId::new();
        let owner_id = RunExecutionOwnerId::new();
        let lease_exp = format_timestamp(now + Duration::minutes(MAX_LEASE_MINUTES));

        let next_seq: i64 = {
            let conn = self.store.connection().lock().unwrap();
            conn.query_row(
                "SELECT COALESCE(MAX(attempt_sequence), 0) + 1 FROM run_attempts WHERE run_id = ?1",
                params![run_id.as_str()],
                |r| r.get(0),
            )?
        };

        let grant_env = EventEnvelope::create(
            WorkshopEventType::RunAttemptGranted.as_str(),
            1,
            workshop_id.clone(),
            "run_attempt",
            AnyOpaqueId::from(&attempt_id),
            now,
            serde_json::json!({
                "run_id": run_id.as_str(),
                "attempt_sequence": next_seq,
                "owner_id": owner_id.as_str(),
                "fence_token": next_seq,
                "backend": selection.backend,
                "provider": selection.provider,
                "model": selection.model,
                "execution_contract": "persistent_lane",
                "lease_expires_at": lease_exp,
            }),
            None,
            None,
            Some(format!("grant:{}:{next_seq}", run_id.as_str())),
            None,
        )?;
        self.store.append(&grant_env)?;

        let start_att_env = EventEnvelope::create(
            WorkshopEventType::RunAttemptStarted.as_str(),
            1,
            workshop_id.clone(),
            "run_attempt",
            AnyOpaqueId::from(&attempt_id),
            Utc::now(),
            serde_json::json!({}),
            None,
            None,
            Some(format!("att-start:{}", attempt_id.as_str())),
            None,
        )?;
        self.store.append(&start_att_env)?;

        let start_run_env = EventEnvelope::create(
            WorkshopEventType::RunStarted.as_str(),
            1,
            workshop_id.clone(),
            "run",
            AnyOpaqueId::from(&run_id),
            Utc::now(),
            serde_json::json!({}),
            None,
            None,
            Some(format!("run-start:{}", run_id.as_str())),
            None,
        )?;
        let start_res = self.store.append(&start_run_env)?;
        self.store
            .project_pending(&CanonicalConversationProjection)?;
        self.emit_event(RunBroadcastEvent {
            channel_id: channel_id.to_string(),
            event_name: "run.lifecycle.changed".into(),
            event_position: Some(start_res.event.position),
            payload: serde_json::json!({"runId": run_id.as_str(), "status": "started"}),
        });

        let secret = {
            let mut auth = self.internal_auth.lock().unwrap();
            auth.agent_credential_for(&InternalAPIExecutionContext {
                principal_id: requested_by.clone(),
                channel_id: channel_id.clone(),
                agent_id: agent_id.clone(),
                runtime_profile_id: runtime_profile_id.clone(),
                private_context,
            })
        };

        let lane_key = RuntimePoolKey::CanonicalLane {
            channel_id: channel_id.to_string(),
            agent_id: agent_id.to_string(),
            runtime_profile_id: runtime_profile_id.to_string(),
        };
        {
            self.active_cancellations
                .lock()
                .unwrap()
                .insert(run_id.to_string(), lane_key.clone());
        }

        let assembled = assemble_turn_context(
            &TurnContextInput {
                fresh_session: true,
                memory_status_line: Some(if self.config.memory_enabled {
                    "[Memory subsystem: enabled]".into()
                } else {
                    "[Memory subsystem: disabled]".into()
                }),
                ..Default::default()
            },
            &user_prompt,
        );

        let (tx, mut rx) = mpsc::channel::<StreamEvent>(64);
        let pool_clone = self.pool.clone();
        let lane_clone = lane_key.clone();
        let sel_clone = selection.clone();
        let identity = AgentRuntimeIdentity {
            os_user,
            principal_id: Some(requested_by.to_string()),
            runtime_profile_id: Some(runtime_profile_id.to_string()),
            internal_api_secret: Some(secret),
        };
        let send_handle = tokio::spawn(async move {
            pool_clone
                .send(
                    &lane_clone,
                    &sel_clone,
                    PromptInput::Text(assembled),
                    Some(&identity),
                    tx,
                )
                .await
        });

        let mut trace_seq = 0i64;
        let mut final_response = None;
        while let Some(ev) = rx.recv().await {
            if let Some(trace) = ev.trace {
                trace_seq += 1;
                {
                    let conn = self.store.connection().lock().unwrap();
                    let _ = conn.execute(
                        "INSERT INTO run_traces (run_id, seq, kind, tool_name, tool_use_id, summary, detail, is_diff, is_error, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        params![
                            run_id.as_str(),
                            trace_seq,
                            match trace.kind {
                                spear_backends::backend::TraceKind::ToolCall => "tool_call",
                                spear_backends::backend::TraceKind::ToolResult => "tool_result",
                            },
                            trace.tool_name,
                            trace.tool_use_id,
                            trace.summary,
                            trace.detail,
                            i64::from(trace.is_diff),
                            i64::from(trace.is_error),
                            format_timestamp(Utc::now()),
                        ],
                    );
                }
                self.emit_event(RunBroadcastEvent {
                    channel_id: channel_id.to_string(),
                    event_name: "run.trace.updated".into(),
                    event_position: None,
                    payload: serde_json::json!({"runId": run_id.as_str(), "latestSeq": trace_seq}),
                });
            } else if ev.done {
                final_response = ev.response;
                break;
            } else if !ev.text_so_far.is_empty() {
                self.emit_event(RunBroadcastEvent {
                    channel_id: channel_id.to_string(),
                    event_name: "run.preview.updated".into(),
                    event_position: None,
                    payload: serde_json::json!({"runId": run_id.as_str(), "text": ev.text_so_far}),
                });
            }
        }
        let _ = send_handle.await;
        {
            self.active_cancellations
                .lock()
                .unwrap()
                .remove(run_id.as_str());
        }

        let agent_principal: String = {
            let conn = self.store.connection().lock().unwrap();
            conn.query_row(
                "SELECT principal_id FROM agents WHERE id = ?1",
                params![agent_id.as_str()],
                |r| r.get(0),
            )?
        };
        let agent_prn = PrincipalId::parse(&agent_principal)?;

        match final_response {
            Some(resp) if resp.success => {
                let res_msg_id = MessageId::new();
                let msg_env = EventEnvelope::create(
                    WorkshopEventType::MessageCreated.as_str(),
                    1,
                    workshop_id.clone(),
                    "message",
                    AnyOpaqueId::from(&res_msg_id),
                    Utc::now(),
                    serde_json::json!({
                        "channel_id": channel_id.as_str(),
                        "author_principal_id": agent_prn.as_str(),
                        "body": resp.text,
                    }),
                    None,
                    Some(agent_prn),
                    Some(format!("run-msg:{}", run_id.as_str())),
                    None,
                )?;
                let msg_res = self.store.append(&msg_env)?;

                let att_done = EventEnvelope::create(
                    WorkshopEventType::RunAttemptCompleted.as_str(),
                    1,
                    workshop_id.clone(),
                    "run_attempt",
                    AnyOpaqueId::from(&attempt_id),
                    Utc::now(),
                    serde_json::json!({}),
                    None,
                    None,
                    Some(format!("att-done:{}", attempt_id.as_str())),
                    None,
                )?;
                self.store.append(&att_done)?;

                let run_done = EventEnvelope::create(
                    WorkshopEventType::RunCompleted.as_str(),
                    1,
                    workshop_id.clone(),
                    "run",
                    AnyOpaqueId::from(&run_id),
                    Utc::now(),
                    serde_json::json!({"result_message_id": res_msg_id.as_str()}),
                    None,
                    None,
                    Some(format!("run-done:{}", run_id.as_str())),
                    None,
                )?;
                let run_res = self.store.append(&run_done)?;
                self.store
                    .project_pending(&CanonicalConversationProjection)?;

                self.emit_event(RunBroadcastEvent {
                    channel_id: channel_id.to_string(),
                    event_name: "timeline.message.created".into(),
                    event_position: Some(msg_res.event.position),
                    payload: serde_json::json!({"messageId": res_msg_id.as_str()}),
                });
                self.emit_event(RunBroadcastEvent {
                    channel_id: channel_id.to_string(),
                    event_name: "run.lifecycle.changed".into(),
                    event_position: Some(run_res.event.position),
                    payload: serde_json::json!({"runId": run_id.as_str(), "status": "completed", "resultMessageId": res_msg_id.as_str()}),
                });
                Ok(resp.text)
            }
            other => {
                let err_msg = other
                    .and_then(|r| r.error)
                    .unwrap_or_else(|| "Agent run failed".into());
                let att_fail = EventEnvelope::create(
                    WorkshopEventType::RunAttemptFailed.as_str(),
                    1,
                    workshop_id.clone(),
                    "run_attempt",
                    AnyOpaqueId::from(&attempt_id),
                    Utc::now(),
                    serde_json::json!({"terminal_code": "backend_error"}),
                    None,
                    None,
                    Some(format!("att-fail:{}", attempt_id.as_str())),
                    None,
                )?;
                self.store.append(&att_fail)?;

                let run_fail = EventEnvelope::create(
                    WorkshopEventType::RunFailed.as_str(),
                    1,
                    workshop_id,
                    "run",
                    AnyOpaqueId::from(&run_id),
                    Utc::now(),
                    serde_json::json!({"terminal_code": "backend_error"}),
                    None,
                    None,
                    Some(format!("run-fail:{}", run_id.as_str())),
                    None,
                )?;
                let fail_res = self.store.append(&run_fail)?;
                self.store
                    .project_pending(&CanonicalConversationProjection)?;
                self.emit_event(RunBroadcastEvent {
                    channel_id: channel_id.to_string(),
                    event_name: "run.lifecycle.changed".into(),
                    event_position: Some(fail_res.event.position),
                    payload: serde_json::json!({"runId": run_id.as_str(), "status": "failed"}),
                });
                Err(ExecutionError::Policy(err_msg))
            }
        }
    }

    pub async fn cancel_run(
        &self,
        workshop_id: &WorkshopId,
        channel_id: &ChannelId,
        actor: &PrincipalId,
        run_id: &RunId,
    ) -> Result<bool, ExecutionError> {
        let cancel_req = EventEnvelope::create(
            WorkshopEventType::RunCancellationRequested.as_str(),
            1,
            workshop_id.clone(),
            "run",
            AnyOpaqueId::from(run_id),
            Utc::now(),
            serde_json::json!({"cancellation_code": "user_requested"}),
            None,
            Some(actor.clone()),
            Some(format!(
                "cancel-req:{}:{}",
                run_id.as_str(),
                Utc::now().timestamp_millis()
            )),
            None,
        )?;
        let res = self.store.append(&cancel_req)?;
        self.store
            .project_pending(&CanonicalConversationProjection)?;
        let lane = {
            self.active_cancellations
                .lock()
                .unwrap()
                .get(run_id.as_str())
                .cloned()
        };
        if let Some(l) = lane {
            self.pool.force_kill_lane(&l).await;
        }
        self.emit_event(RunBroadcastEvent {
            channel_id: channel_id.to_string(),
            event_name: "run.lifecycle.changed".into(),
            event_position: Some(res.event.position),
            payload: serde_json::json!({"runId": run_id.as_str(), "status": "cancelling"}),
        });
        Ok(true)
    }

    /// Check delegation depth and cycle invariants before spawning a delegated run.
    pub fn check_delegation_limits(
        &self,
        parent_run_id: &str,
        request_hash: &str,
    ) -> Result<usize, ExecutionError> {
        let conn = self.store.connection().lock().unwrap();
        // Walk parent_run_id chain
        let mut depth = 1usize;
        let mut cur = Some(parent_run_id.to_string());
        let mut seen = std::collections::BTreeSet::new();
        while let Some(rid) = cur {
            if !seen.insert(rid.clone()) {
                return Err(ExecutionError::Policy("Delegation cycle detected".into()));
            }
            let next: Option<Option<String>> = conn
                .query_row(
                    "SELECT parent_run_id FROM runs WHERE id = ?1",
                    params![rid],
                    |r| r.get(0),
                )
                .optional()?;
            cur = next.flatten();
            if cur.is_some() {
                depth += 1;
            }
        }
        if depth > DELEGATION_MAX_DEPTH {
            return Err(ExecutionError::Policy(format!(
                "Delegation depth {depth} exceeds max {DELEGATION_MAX_DEPTH}"
            )));
        }
        let dup: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agent_delegations WHERE parent_run_id = ?1 AND request_hash = ?2",
            params![parent_run_id, request_hash],
            |r| r.get(0),
        )?;
        if dup > 0 {
            return Err(ExecutionError::Policy("repeated_handoff".into()));
        }
        Ok(depth)
    }
}

pub fn default_workspace_for_config(config: &Config) -> PathBuf {
    config
        .workspace_base
        .clone()
        .unwrap_or_else(|| config.data_dir.clone())
}

pub fn parse_lease_time(ts: &str) -> Option<chrono::DateTime<Utc>> {
    parse_timestamp(ts).ok()
}
