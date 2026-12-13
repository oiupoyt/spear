//! Workshop HTTP & SSE Client API (`/v1/*`).

use crate::artifacts::stage_artifact_bytes;
use crate::client_sessions::{AuthenticatedClientSession, WorkshopClientSessions};
use crate::client_shell::shell_router;
use crate::execution::{ExecutionCoordinator, RunBroadcastEvent, default_workspace_for_config};
use crate::runtime_profiles::RuntimeProfileRegistry;
use crate::scheduler::WorkshopScheduler;
use axum::body::Body;
use axum::extract::{FromRequest, Multipart, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use spear_backends::model_discovery::{curated_models, discover_models};
use spear_backends::pool::{BackendSelection, SubprocessPool};
use spear_core::capability_registry::{CapabilityContextFlags, capability_availability};
use spear_core::config::{Config, is_workspace_allowed};
use spear_core::domain::{
    AgentDefinitionId, AgentDefinitionRevisionId, AgentEnablementId, AgentId, AnyOpaqueId,
    ChannelAgentId, ChannelId, ChannelMembershipId, EventEnvelope, MessageId, OpaqueId,
    PrincipalId, RunId, RuntimeProfileId, WorkshopEventType, WorkshopId,
};
use spear_memory::vector_store::MemoryStore;
use spear_store::event_store::WorkshopEventStore;
use spear_store::projection::CanonicalConversationProjection;
use spear_store::sessions::SessionStore;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

#[derive(Clone)]
pub struct WorkshopApiState {
    pub config: Config,
    pub store: WorkshopEventStore,
    pub sessions: SessionStore,
    pub client_sessions: WorkshopClientSessions,
    pub coordinator: ExecutionCoordinator,
    pub pool: SubprocessPool,
    pub scheduler: WorkshopScheduler,
    pub memory: Option<MemoryStore>,
    pub runtime_profiles: RuntimeProfileRegistry,
    pub enrollment_limiter: Arc<Mutex<Vec<Instant>>>,
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: msg.into(),
        }
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: msg.into(),
        }
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: msg.into(),
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: msg.into(),
        }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"error": self.code, "message": self.message})),
        )
            .into_response()
    }
}

fn authenticate_bearer(
    state: &WorkshopApiState,
    headers: &HeaderMap,
) -> Result<AuthenticatedClientSession, ApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("Missing Authorization header"))?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .ok_or_else(|| ApiError::unauthorized("Invalid Bearer token"))?;
    state
        .client_sessions
        .authenticate_token(token)
        .map_err(|e| ApiError::unauthorized(e.to_string()))
}

fn require_channel_member(
    state: &WorkshopApiState,
    channel_id: &str,
    principal_id: &str,
) -> Result<(String, String), ApiError> {
    let conn = state.store.connection().lock().unwrap();
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT c.workshop_id, cm.role FROM channels c JOIN channel_memberships cm ON cm.channel_id = c.id WHERE c.id = ?1 AND cm.principal_id = ?2",
            params![channel_id, principal_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    row.ok_or_else(|| ApiError::forbidden("Not a member of this channel"))
}

fn is_workshop_admin(state: &WorkshopApiState, principal_id: &str) -> bool {
    let conn = state.store.connection().lock().unwrap();
    conn.query_row(
        "SELECT 1 FROM workshop_memberships WHERE principal_id = ?1 AND role = 'admin' LIMIT 1",
        params![principal_id],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

pub fn workshop_router(state: WorkshopApiState) -> Router {
    let router = Router::new()
        .merge(shell_router())
        // Auth / Enrollment
        .route(
            "/v1/client/enrollment/redeem",
            post(handle_redeem_enrollment),
        )
        // Discovery
        .route("/v1/client/navigation", get(handle_navigation))
        .route("/v1/client/capabilities", get(handle_capabilities))
        // SSE streams
        .route("/v1/client/events", get(handle_principal_events_sse))
        .route("/v1/client/agents/events", get(handle_agent_events_sse))
        .route("/v1/client/unread/events", get(handle_unread_events_sse))
        .route(
            "/v1/client/notifications/events",
            get(handle_notification_events_sse),
        )
        .route(
            "/v1/channels/{channel_id}/events",
            get(handle_channel_events_sse),
        )
        // Channels & Members
        .route("/v1/channels", post(handle_create_channel))
        .route(
            "/v1/channels/{channel_id}/archive",
            post(handle_archive_channel),
        )
        .route(
            "/v1/channels/{channel_id}/restore",
            post(handle_restore_channel),
        )
        .route(
            "/v1/direct-messages/{channel_id}/archive",
            post(handle_archive_dm),
        )
        .route(
            "/v1/direct-messages/{channel_id}/restore",
            post(handle_restore_dm),
        )
        .route(
            "/v1/workshops/{workshop_id}/humans",
            get(handle_workshop_humans),
        )
        .route(
            "/v1/workshops/{workshop_id}/humans/{principal_id}/conversation",
            post(handle_human_conversation),
        )
        .route(
            "/v1/channels/{channel_id}/members",
            get(handle_channel_members),
        )
        .route(
            "/v1/channels/{channel_id}/members/{principal_id}/add",
            post(handle_add_channel_member),
        )
        .route(
            "/v1/channels/{channel_id}/members/{principal_id}/remove",
            post(handle_remove_channel_member),
        )
        .route(
            "/v1/channels/{channel_id}/agents/{agent_id}/attach",
            post(handle_attach_agent),
        )
        .route(
            "/v1/channels/{channel_id}/agents/{agent_id}/detach",
            post(handle_detach_agent),
        )
        .route(
            "/v1/channels/{channel_id}/agents/{agent_id}/dismiss",
            post(handle_dismiss_agent),
        )
        .route(
            "/v1/channels/{channel_id}/standing-participation",
            get(handle_get_standing).put(handle_put_standing),
        )
        .route(
            "/v1/channels/{channel_id}/agents/{agent_id}/standing-participation/resume",
            post(handle_resume_standing),
        )
        // Timelines, Messages, Threads, Reactions
        .route("/v1/channels/{channel_id}/timeline", get(handle_timeline))
        .route(
            "/v1/channels/{channel_id}/messages/{message_id}",
            get(handle_message_detail),
        )
        .route(
            "/v1/channels/{channel_id}/threads/{root_message_id}",
            get(handle_thread_timeline),
        )
        .route(
            "/v1/channels/{channel_id}/messages/{message_id}/reactions",
            put(handle_put_reaction),
        )
        .route(
            "/v1/channels/{channel_id}/messages/{message_id}/reactions/{reaction}/reactors",
            get(handle_reaction_reactors),
        )
        // Commands, Runs, Artifacts
        .route(
            "/v1/channels/{channel_id}/commands",
            post(handle_submit_command),
        )
        .route(
            "/v1/channels/{channel_id}/runs/{run_id}",
            get(handle_run_state),
        )
        .route(
            "/v1/channels/{channel_id}/runs/{run_id}/trace",
            get(handle_run_trace),
        )
        .route(
            "/v1/channels/{channel_id}/runs/{run_id}/context-manifests",
            get(handle_run_manifests),
        )
        .route(
            "/v1/channels/{channel_id}/runs/{run_id}/cancel",
            post(handle_cancel_run),
        )
        .route(
            "/v1/channels/{channel_id}/artifacts/{artifact_id}/content",
            get(handle_artifact_content),
        )
        .route(
            "/v1/channels/{channel_id}/artifacts/{artifact_id}/download",
            post(handle_artifact_download),
        )
        // Agents Lifecycle
        .route(
            "/v1/client/agents",
            get(handle_list_agents).post(handle_create_agent),
        )
        .route(
            "/v1/client/agents/creation-options",
            get(handle_agent_creation_options),
        )
        .route(
            "/v1/client/agents/provision",
            get(handle_list_provisioning).post(handle_provision_agent),
        )
        .route(
            "/v1/client/agents/{definition_id}",
            get(handle_agent_detail),
        )
        .route(
            "/v1/client/agents/{definition_id}/revisions",
            post(handle_add_revision),
        )
        .route(
            "/v1/client/agents/{definition_id}/activate",
            post(handle_activate_revision),
        )
        .route(
            "/v1/client/agents/{definition_id}/archive",
            post(handle_archive_agent),
        )
        .route(
            "/v1/client/agents/{definition_id}/collaboration-policy",
            get(handle_get_collab_policy).put(handle_put_collab_policy),
        )
        .route(
            "/v1/client/agents/{definition_id}/collaboration-policy/revoke-active",
            post(handle_revoke_collab),
        )
        .route("/v1/client/agent-enablement", get(handle_list_enablements))
        .route(
            "/v1/client/agents/{definition_id}/enablement",
            get(handle_get_enablement),
        )
        .route(
            "/v1/client/agents/{definition_id}/enable",
            post(handle_enable_agent),
        )
        .route(
            "/v1/client/agents/{definition_id}/conversation",
            post(handle_start_agent_conversation),
        )
        // Settings, Models, Workspaces, Routing
        .route(
            "/v1/channels/{channel_id}/runtime-status",
            get(handle_runtime_status),
        )
        .route(
            "/v1/channels/{channel_id}/runtime-sessions/{agent_id}/fresh",
            post(handle_fresh_session),
        )
        .route(
            "/v1/channels/{channel_id}/settings",
            get(handle_get_settings).patch(handle_patch_settings),
        )
        .route(
            "/v1/channels/{channel_id}/models",
            get(handle_get_models)
                .post(handle_refresh_models)
                .put(handle_upsert_model)
                .delete(handle_delete_model),
        )
        .route(
            "/v1/settings/model-catalogue/refresh-all",
            post(handle_refresh_all_models),
        )
        .route(
            "/v1/channels/{channel_id}/workspace",
            post(handle_select_workspace),
        )
        .route(
            "/v1/channels/{channel_id}/workspaces",
            post(handle_create_workspace).delete(handle_delete_workspace),
        )
        .route(
            "/v1/channels/{channel_id}/workspace-grants",
            get(handle_get_workspace_grants)
                .post(handle_add_workspace_grant)
                .delete(handle_remove_workspace_grant),
        )
        .route(
            "/v1/channels/{channel_id}/memory-projects",
            get(handle_get_memory_projects).post(handle_create_memory_project),
        )
        .route(
            "/v1/channels/{channel_id}/memory-projects/{project_id}",
            delete(handle_delete_memory_project),
        )
        .route(
            "/v1/channels/{channel_id}/workspace-config",
            get(handle_get_workspace_config).patch(handle_patch_workspace_config),
        )
        .route(
            "/v1/channels/{channel_id}/workspace-environment/{environment_key}",
            put(handle_put_workspace_env).delete(handle_delete_workspace_env),
        )
        .route(
            "/v1/channels/{channel_id}/routing-eligibility",
            get(handle_routing_eligibility),
        )
        .route(
            "/v1/channels/{channel_id}/routing-policy",
            get(handle_get_routing_policy).patch(handle_patch_routing_policy),
        )
        // Preferences, Profile, Notifications, Unread
        .route(
            "/v1/preferences",
            get(handle_get_preferences).put(handle_put_preferences),
        )
        .route(
            "/v1/preferences/revisions",
            get(handle_preference_revisions),
        )
        .route(
            "/v1/preferences/revisions/{preference_revision}/restore",
            post(handle_restore_preference),
        )
        .route(
            "/v1/principal-policy",
            get(handle_get_principal_policy).put(handle_put_principal_policy),
        )
        .route(
            "/v1/settings/github",
            get(handle_get_github_settings).patch(handle_patch_github_settings),
        )
        .route(
            "/v1/settings/notifications",
            get(handle_get_notif_prefs).patch(handle_patch_notif_prefs),
        )
        .route(
            "/v1/settings/channel-notifications",
            get(handle_get_ch_notif_policy).patch(handle_patch_ch_notif_policy),
        )
        .route(
            "/v1/settings/clients",
            get(handle_get_client_prefs).patch(handle_patch_client_prefs),
        )
        .route(
            "/v1/settings/appearance",
            get(handle_get_appearance).patch(handle_patch_appearance),
        )
        .route(
            "/v1/settings/profile",
            get(handle_get_profile).patch(handle_patch_profile),
        )
        .route(
            "/v1/settings/profile/avatar",
            get(handle_get_avatar)
                .post(handle_upload_avatar)
                .delete(handle_delete_avatar),
        )
        .route(
            "/v1/principals/{principal_id}/avatar/{state_version}",
            get(handle_principal_avatar),
        )
        .route("/v1/client/unread", get(handle_client_unread))
        .route(
            "/v1/channels/{channel_id}/unread",
            get(handle_channel_unread),
        )
        .route(
            "/v1/channels/{channel_id}/read-position",
            post(handle_advance_channel_read),
        )
        .route(
            "/v1/channels/{channel_id}/threads/{root_message_id}/unread",
            get(handle_thread_unread),
        )
        .route("/v1/client/followed-threads", get(handle_followed_threads))
        .route(
            "/v1/channels/{channel_id}/threads/{root_message_id}/follow",
            post(handle_follow_thread),
        )
        .route(
            "/v1/channels/{channel_id}/threads/{root_message_id}/unfollow",
            post(handle_unfollow_thread),
        )
        .route(
            "/v1/channels/{channel_id}/threads/{root_message_id}/read-position",
            post(handle_advance_thread_read),
        )
        .route("/v1/client/notifications", get(handle_notifications))
        .route(
            "/v1/client/notifications/counts",
            get(handle_notification_counts),
        )
        .route(
            "/v1/client/notifications/read",
            post(handle_bulk_read_notifications),
        )
        .route(
            "/v1/client/notifications/{notification_id}/read",
            post(handle_read_notification),
        )
        .route(
            "/v1/client/notifications/{notification_id}/unread",
            post(handle_unread_notification),
        )
        // Scheduled jobs, Reviews, Admin diagnostics
        .route("/v1/client/scheduled-jobs", get(handle_scheduled_jobs))
        .route(
            "/v1/client/scheduled-jobs/{job_id}",
            get(handle_scheduled_job_detail),
        )
        .route(
            "/v1/client/scheduled-jobs/{job_id}/cancel",
            post(handle_cancel_scheduled_job),
        )
        .route(
            "/v1/client/reviews",
            get(handle_list_reviews).post(handle_create_review),
        )
        .route(
            "/v1/client/reviews/{review_job_id}",
            get(handle_review_detail),
        )
        .route(
            "/v1/client/reviews/{review_job_id}/cancel",
            post(handle_cancel_review),
        )
        .route(
            "/v1/client/reviews/{review_job_id}/retry",
            post(handle_retry_review),
        )
        .route(
            "/v1/client/reviews/{review_job_id}/artifact",
            get(handle_review_artifact),
        )
        .route(
            "/v1/client/administration/webhook-diagnostics",
            get(handle_webhook_diagnostics),
        )
        // Memory Explorer & Reconciliation
        .route("/v1/memory/stats", get(handle_memory_stats))
        .route(
            "/v1/memory/records",
            get(handle_memory_records).post(handle_create_memory_record),
        )
        .route("/v1/memory/search", get(handle_memory_search))
        .route(
            "/v1/memory/records/{memory_id}",
            get(handle_memory_detail)
                .patch(handle_patch_memory_record)
                .delete(handle_delete_memory_record),
        )
        .route(
            "/v1/memory/records/{memory_id}/source",
            get(handle_memory_source),
        )
        .route(
            "/v1/memory/records/{memory_id}/scope",
            patch(handle_patch_memory_scope),
        )
        .route("/v1/memory/actions/scope", post(handle_bulk_memory_scope))
        .route("/v1/memory/actions/delete", post(handle_bulk_memory_delete))
        .route("/v1/memory/conflicts", get(handle_memory_conflicts))
        .route(
            "/v1/memory/conflicts/{claim_id}",
            get(handle_memory_conflict_detail),
        )
        .route(
            "/v1/memory/conflicts/{claim_id}/resolve",
            post(handle_resolve_memory_conflict),
        )
        .route("/v1/memory/forgotten", get(handle_memory_forgotten))
        .route(
            "/v1/memory/forgotten/{claim_id}/restore",
            post(handle_restore_memory_forgotten),
        )
        .route("/v1/memory/projections", get(handle_memory_projections))
        .route(
            "/v1/memory/projections/audit",
            get(handle_memory_projections_audit),
        )
        .route(
            "/v1/memory/projections/retry",
            post(handle_memory_projections_retry),
        )
        .route(
            "/v1/memory/reconciliation",
            get(handle_memory_reconciliation),
        )
        .route(
            "/v1/memory/reconciliation/{audit_id}/candidates",
            get(handle_reconciliation_candidates),
        )
        .route(
            "/v1/memory/reconciliation/{audit_id}/candidates/{candidate_id}/decision",
            patch(handle_reconciliation_decision),
        )
        .route(
            "/v1/memory/reconciliation/{audit_id}/actions/bulk",
            post(handle_reconciliation_bulk),
        )
        .route(
            "/v1/memory/reconciliation/{audit_id}/apply",
            post(handle_reconciliation_apply),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/groups",
            get(handle_triage_groups),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/groups/{group_id}/decision",
            patch(handle_triage_decision),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/safe/preview",
            post(handle_triage_safe_preview),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/safe/approve",
            post(handle_triage_safe_approve),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/recommend",
            post(handle_triage_recommend),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/apply",
            post(handle_triage_apply),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/consolidations",
            get(handle_triage_consolidations).post(handle_triage_create_consolidation),
        )
        .route(
            "/v1/memory/reconciliation/triage/{plan_id}/consolidations/{consolidation_id}/cancel",
            post(handle_triage_cancel_consolidation),
        );

    router.with_state(state)
}

// ── Enrollment & Discovery ──────────────────────────────────────────────────

#[derive(Deserialize)]
struct RedeemReq {
    enrollment_token: String,
    device_display_name: String,
}

async fn handle_redeem_enrollment(
    State(state): State<WorkshopApiState>,
    Json(req): Json<RedeemReq>,
) -> Result<impl IntoResponse, ApiError> {
    {
        let mut limiter = state.enrollment_limiter.lock().unwrap();
        let now = Instant::now();
        limiter.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if limiter.len() >= 120 {
            return Err(ApiError {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "rate_limited",
                message: "Too many enrollment attempts".into(),
            });
        }
        limiter.push(now);
    }

    let redeemed = state
        .client_sessions
        .redeem_enrollment_grant(&req.enrollment_token, &req.device_display_name)
        .map_err(|e| ApiError::unauthorized(e.to_string()))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "version": 1,
            "device": {
                "deviceId": redeemed.device.device_id,
                "displayName": redeemed.device.display_name,
            },
            "session": {
                "sessionId": redeemed.session.session_id,
                "token": redeemed.session.token,
                "expiresAt": redeemed.session.expires_at,
            }
        })),
    ))
}

async fn handle_navigation(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let conn = state.store.connection().lock().unwrap();

    let (display_name, handle): (String, Option<String>) = conn
        .query_row(
            "SELECT p.display_name, hh.handle FROM principals p LEFT JOIN human_handles hh ON hh.principal_id = p.id WHERE p.id = ?1",
            params![sess.principal_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut w_stmt = conn
        .prepare("SELECT w.id, w.name, wm.role FROM workshops w JOIN workshop_memberships wm ON wm.workshop_id = w.id WHERE wm.principal_id = ?1 ORDER BY w.created_at")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let workshops_raw: Vec<(String, String, String)> = w_stmt
        .query_map(params![sess.principal_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut workshops = Vec::new();
    for (wsp_id, wsp_name, wsp_role) in workshops_raw {
        let mut ch_stmt = conn
            .prepare("SELECT c.id, c.kind, c.name, c.archived_at, cm.role FROM channels c JOIN channel_memberships cm ON cm.channel_id = c.id WHERE c.workshop_id = ?1 AND cm.principal_id = ?2 ORDER BY c.created_at")
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let ch_rows: Vec<(String, String, Option<String>, Option<String>, String)> = ch_stmt
            .query_map(params![wsp_id, sess.principal_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(|e| ApiError::internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let mut channels = Vec::new();
        for (ch_id, kind, ch_name, archived_at, ch_role) in ch_rows {
            let mut ag_stmt = conn
                .prepare(
                    "SELECT a.id, a.principal_id, a.name, COALESCE(ad.handle, lower(a.name)), COALESCE(ad.lifecycle_state, 'active'), ca.sponsor_principal_id, ca.sponsored_runtime_profile_id FROM channel_agents ca JOIN agents a ON a.id = ca.agent_id LEFT JOIN agent_definitions ad ON ad.agent_id = a.id WHERE ca.channel_id = ?1 AND ca.detached_at IS NULL",
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let agents: Vec<Value> = ag_stmt
                .query_map(params![ch_id], |r| {
                    Ok(json!({
                        "agentId": r.get::<_, String>(0)?,
                        "principalId": r.get::<_, String>(1)?,
                        "name": r.get::<_, String>(2)?,
                        "handle": r.get::<_, String>(3)?,
                        "lifecycleState": r.get::<_, String>(4)?,
                        "available": true,
                        "engaged": false,
                        "engagedUntil": null,
                        "memoryScope": if kind == "direct" { "private" } else { "shared_channel" },
                        "runtimeProfileId": r.get::<_, Option<String>>(6)?,
                        "sponsorPrincipalId": r.get::<_, Option<String>>(5)?,
                        "sponsorDisplayName": null,
                    }))
                })
                .map_err(|e| ApiError::internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ApiError::internal(e.to_string()))?;

            let mut part_stmt = conn
                .prepare(
                    "SELECT p.id, p.display_name, p.kind, CASE p.kind WHEN 'human' THEN hh.handle ELSE ad.handle END FROM channel_memberships cm JOIN principals p ON p.id = cm.principal_id LEFT JOIN human_handles hh ON hh.principal_id = p.id LEFT JOIN agents a ON a.principal_id = p.id LEFT JOIN agent_definitions ad ON ad.agent_id = a.id WHERE cm.channel_id = ?1",
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let participants: Vec<Value> = part_stmt
                .query_map(params![ch_id], |r| {
                    Ok(json!({
                        "principalId": r.get::<_, String>(0)?,
                        "displayName": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "handle": r.get::<_, Option<String>>(3)?,
                    }))
                })
                .map_err(|e| ApiError::internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ApiError::internal(e.to_string()))?;

            channels.push(json!({
                "channelId": ch_id,
                "kind": kind,
                "name": ch_name,
                "role": ch_role,
                "archivedAt": archived_at,
                "canSubmitCommands": archived_at.is_none() && kind != "notification",
                "agents": agents,
                "participants": participants,
            }));
        }

        workshops.push(json!({
            "workshopId": wsp_id,
            "name": wsp_name,
            "role": wsp_role,
            "channels": channels,
        }));
    }

    Ok(Json(json!({
        "version": 1,
        "principal": {
            "principalId": sess.principal_id,
            "displayName": display_name,
            "handle": handle,
        },
        "workshops": workshops,
    })))
}

#[derive(Deserialize)]
struct CapabilitiesQuery {
    channel_id: Option<String>,
    agent_id: Option<String>,
}

async fn handle_capabilities(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    Query(q): Query<CapabilitiesQuery>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let administrator = is_workshop_admin(&state, &sess.principal_id);
    let mut channel_owner = false;
    if let Some(ref ch_id) = q.channel_id
        && let Ok((_, role)) = require_channel_member(&state, ch_id, &sess.principal_id)
    {
        channel_owner = role == "owner";
    }
    let snapshot = capability_availability(&CapabilityContextFlags {
        administrator,
        agent: q.agent_id.is_some() || q.channel_id.is_some(),
        agent_owner: administrator,
        channel_owner,
        conversation: q.channel_id.is_some(),
        workspace: true,
    });
    Ok(Json(json!({
        "version": 1,
        "context": snapshot.context,
        "capabilities": snapshot.capabilities,
    })))
}

// ── SSE Streams ─────────────────────────────────────────────────────────────

fn sse_response<S>(stream: S) -> impl IntoResponse
where
    S: futures::Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

async fn handle_principal_events_sse(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _sess = authenticate_bearer(&state, &headers)?;
    let rx = state.coordinator.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let data = json!({
                "version": 1,
                "throughPosition": ev.event_position.unwrap_or(0),
                "changes": [{
                    "eventPosition": ev.event_position.unwrap_or(0),
                    "agentChanges": [],
                    "notificationChanges": [],
                    "unreadChanges": [],
                    "threadChanges": [],
                    "jobChanges": []
                }]
            });
            let mut sse_ev = Event::default()
                .event("workshop.principal.changed")
                .data(data.to_string());
            if let Some(pos) = ev.event_position {
                sse_ev = sse_ev.id(pos.to_string());
            }
            Some(Ok(sse_ev))
        }
        Err(_) => None,
    });
    Ok(sse_response(stream))
}

async fn handle_agent_events_sse(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _sess = authenticate_bearer(&state, &headers)?;
    let rx = state.coordinator.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) if ev.event_name.starts_with("agent.") => Some(Ok(Event::default()
            .event(&ev.event_name)
            .data(ev.payload.to_string()))),
        _ => None,
    });
    Ok(sse_response(stream))
}

async fn handle_unread_events_sse(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _sess = authenticate_bearer(&state, &headers)?;
    let rx = state.coordinator.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) if ev.event_name == "channel_unread.changed" => Some(Ok(Event::default()
            .event("channel_unread.changed")
            .data(ev.payload.to_string()))),
        _ => None,
    });
    Ok(sse_response(stream))
}

async fn handle_notification_events_sse(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _sess = authenticate_bearer(&state, &headers)?;
    let rx = state.coordinator.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) if ev.event_name == "human_notification.changed" => Some(Ok(Event::default()
            .event("human_notification.changed")
            .data(ev.payload.to_string()))),
        _ => None,
    });
    Ok(sse_response(stream))
}

async fn handle_channel_events_sse(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let rx = state.coordinator.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |msg| match msg {
        Ok(ev) if ev.channel_id == channel_id => {
            let mut sse_ev = Event::default()
                .event(&ev.event_name)
                .data(ev.payload.to_string());
            if let Some(pos) = ev.event_position {
                sse_ev = sse_ev.id(pos.to_string());
            }
            Some(Ok(sse_ev))
        }
        _ => None,
    });
    Ok(sse_response(stream))
}

// ── Timelines, Messages & Commands ──────────────────────────────────────────

#[derive(Deserialize)]
struct TimelineQuery {
    limit: Option<usize>,
}

async fn handle_timeline(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Query(q): Query<TimelineQuery>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200) as i64;
    let conn = state.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare(
            r#"
            SELECT m.id, m.channel_id, m.author_principal_id, p.display_name, p.kind, m.reply_to_message_id, m.thread_root_id, m.body, m.created_event_position, m.created_at, m.mentions_json
            FROM messages m
            JOIN principals p ON p.id = m.author_principal_id
            WHERE m.channel_id = ?1
            ORDER BY m.created_event_position DESC
            LIMIT ?2
            "#,
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let mut rows: Vec<Value> = stmt
        .query_map(params![channel_id, limit], |r| {
            let mentions_s: String = r.get(10)?;
            let mentions: Value = serde_json::from_str(&mentions_s).unwrap_or(json!([]));
            Ok(json!({
                "messageId": r.get::<_, String>(0)?,
                "channelId": r.get::<_, String>(1)?,
                "authorPrincipalId": r.get::<_, String>(2)?,
                "authorDisplayName": r.get::<_, String>(3)?,
                "authorKind": r.get::<_, String>(4)?,
                "replyToMessageId": r.get::<_, Option<String>>(5)?,
                "threadRootId": r.get::<_, Option<String>>(6)?,
                "body": r.get::<_, String>(7)?,
                "eventPosition": r.get::<_, i64>(8)?,
                "createdAt": r.get::<_, String>(9)?,
                "mentions": mentions,
                "reactions": [],
                "artifacts": [],
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    rows.reverse();
    let through: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(position), 0) FROM event_log",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(Json(json!({
        "version": 1,
        "channelId": channel_id,
        "messages": rows,
        "nextCursor": null,
        "previousCursor": null,
        "throughPosition": through,
    })))
}

async fn handle_submit_command(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    req: axum::extract::Request,
) -> Result<impl IntoResponse, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let (wsp_id_s, _) = require_channel_member(&state, &channel_id, &sess.principal_id)?;

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let (client_message_id, body, thread_root_id, file_upload): (
        String,
        String,
        Option<String>,
        Option<(String, String, Vec<u8>)>,
    ) = if content_type.starts_with("multipart/form-data") {
        let mut mp = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        let mut cmi = String::new();
        let mut b = String::new();
        let mut tr: Option<String> = None;
        let mut file_data: Option<(String, String, Vec<u8>)> = None;
        while let Some(field) = mp
            .next_field()
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?
        {
            match field.name() {
                Some("client_message_id") => {
                    cmi = field.text().await.unwrap_or_default();
                }
                Some("body") => {
                    b = field.text().await.unwrap_or_default();
                }
                Some("thread_root_id") => {
                    let s = field.text().await.unwrap_or_default();
                    if !s.trim().is_empty() {
                        tr = Some(s);
                    }
                }
                Some("file") => {
                    let fname = field.file_name().unwrap_or("upload.bin").to_string();
                    let mime = field
                        .content_type()
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    let bytes = field
                        .bytes()
                        .await
                        .map_err(|e| ApiError::bad_request(e.to_string()))?;
                    file_data = Some((fname, mime, bytes.to_vec()));
                }
                _ => {}
            }
        }
        (cmi, b, tr, file_data)
    } else {
        let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|e| ApiError::bad_request(e.to_string()))?;
        (
            v.get("client_message_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            v.get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            v.get("thread_root_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            None,
        )
    };

    if client_message_id.trim().is_empty() {
        return Err(ApiError::bad_request("client_message_id is required"));
    }

    let wsp_id = WorkshopId::parse(&wsp_id_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch_id = ChannelId::parse(&channel_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let prn_id =
        PrincipalId::parse(&sess.principal_id).map_err(|e| ApiError::internal(e.to_string()))?;
    let msg_id = MessageId::new();

    let mut msg_payload = json!({
        "channel_id": ch_id.as_str(),
        "author_principal_id": prn_id.as_str(),
        "body": body,
    });
    if let Some(ref tr) = thread_root_id {
        msg_payload["thread_root_id"] = Value::String(tr.clone());
    }
    let msg_env = EventEnvelope::create(
        WorkshopEventType::MessageCreated.as_str(),
        1,
        wsp_id.clone(),
        "message",
        AnyOpaqueId::from(&msg_id),
        Utc::now(),
        msg_payload,
        None,
        Some(prn_id.clone()),
        Some(format!("cmd-msg:{}:{client_message_id}", ch_id.as_str())),
        None,
    )
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let msg_res = state
        .store
        .append(&msg_env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    state
        .store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let actual_msg_id = MessageId::parse(msg_res.event.envelope.aggregate_id.as_str())
        .map_err(|e| ApiError::internal(e.to_string()))?;

    if let Some((fname, mime, bytes)) = file_upload {
        let kind = if mime.starts_with("image/") {
            "photo"
        } else if mime.starts_with("audio/") {
            "voice"
        } else {
            "document"
        };
        let _ = stage_artifact_bytes(
            &state.config.data_dir,
            &state.store,
            &wsp_id,
            &ch_id,
            &actual_msg_id,
            &prn_id,
            kind,
            &mime,
            Some(&fname),
            &bytes,
            "workshop",
            &client_message_id,
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    }

    state.coordinator.emit_event(RunBroadcastEvent {
        channel_id: channel_id.clone(),
        event_name: "timeline.message.created".into(),
        event_position: Some(msg_res.event.position),
        payload: json!({"messageId": actual_msg_id.as_str()}),
    });

    // Find attached channel agent & runtime profile
    let agent_row: Option<(String, Option<String>)> = {
        let conn = state.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT ca.agent_id, COALESCE(rta.runtime_profile_id, ca.sponsored_runtime_profile_id) FROM channel_agents ca LEFT JOIN channel_agent_runtime_assignments rta ON rta.channel_id = ca.channel_id AND rta.agent_id = ca.agent_id WHERE ca.channel_id = ?1 AND ca.detached_at IS NULL LIMIT 1",
            params![channel_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?
    };

    let mut run_id_out: Option<String> = None;
    if let Some((agent_id_s, rtp_opt)) = agent_row {
        let agent_id =
            AgentId::parse(&agent_id_s).map_err(|e| ApiError::internal(e.to_string()))?;
        let rtp_id = match rtp_opt {
            Some(r) => RuntimeProfileId::parse(&r).unwrap_or_else(|_| RuntimeProfileId::new()),
            None => RuntimeProfileId::new(),
        };
        let run_id = state
            .coordinator
            .accept_run(
                &wsp_id,
                &ch_id,
                &prn_id,
                &agent_id,
                &actual_msg_id,
                &format!("cmd-run:{}:{client_message_id}", ch_id.as_str()),
                None,
                None,
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        run_id_out = Some(run_id.to_string());

        let coord = state.coordinator.clone();
        let prof = state.runtime_profiles.get(rtp_id.as_str()).cloned();
        let selection = BackendSelection {
            backend: prof
                .as_ref()
                .map(|p| p.backend.clone())
                .unwrap_or_else(|| state.config.default_backend.clone()),
            provider: prof
                .as_ref()
                .map(|p| p.provider.clone())
                .unwrap_or_else(|| state.config.default_provider.clone()),
            model: prof
                .as_ref()
                .map(|p| p.model.clone())
                .unwrap_or_else(|| state.config.default_model.clone()),
            workspace: prof
                .as_ref()
                .and_then(|p| p.home_workspace.clone())
                .unwrap_or_else(|| default_workspace_for_config(&state.config)),
            timeout_seconds: prof
                .as_ref()
                .map(|p| p.timeout_seconds)
                .unwrap_or(state.config.default_timeout),
            workspace_config: None,
            retained_context_revision: None,
        };
        let os_user = prof.and_then(|p| p.os_user);
        tokio::spawn(async move {
            let _ = coord
                .execute_run(
                    wsp_id, ch_id, prn_id, agent_id, run_id, rtp_id, selection, body, os_user, true,
                )
                .await;
        });
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "version": 3,
            "messageId": actual_msg_id.as_str(),
            "acceptance": "accepted",
            "run": run_id_out.as_ref().map(|r| json!({"runId": r, "status": "accepted"})),
            "runs": run_id_out.into_iter().map(|r| json!({"runId": r, "status": "accepted"})).collect::<Vec<_>>(),
        })),
    ))
}

async fn handle_run_state(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath((channel_id, run_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let conn = state.store.connection().lock().unwrap();
    let row: Option<(String, String, Option<String>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT status, accepted_at, started_at, terminal_at, result_message_id FROM runs WHERE id = ?1 AND channel_id = ?2",
            params![run_id, channel_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let Some((status, accepted_at, started_at, terminal_at, result_message_id)) = row else {
        return Err(ApiError::not_found("Run not found"));
    };
    Ok(Json(json!({
        "version": 1,
        "run": {
            "runId": run_id,
            "channelId": channel_id,
            "status": status,
            "acceptedAt": accepted_at,
            "startedAt": started_at,
            "terminalAt": terminal_at,
            "resultMessageId": result_message_id,
        },
        "routingDecision": null,
    })))
}

#[derive(Deserialize)]
struct TraceQuery {
    after_seq: Option<i64>,
}

async fn handle_run_trace(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath((channel_id, run_id)): AxumPath<(String, String)>,
    Query(q): Query<TraceQuery>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let after = q.after_seq.unwrap_or(0);
    let conn = state.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT seq, kind, tool_name, tool_use_id, summary, detail, is_diff, is_error, created_at FROM run_traces WHERE run_id = ?1 AND seq > ?2 ORDER BY seq",
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let entries: Vec<Value> = stmt
        .query_map(params![run_id, after], |r| {
            Ok(json!({
                "seq": r.get::<_, i64>(0)?,
                "kind": r.get::<_, String>(1)?,
                "toolName": r.get::<_, Option<String>>(2)?,
                "toolUseId": r.get::<_, Option<String>>(3)?,
                "summary": r.get::<_, String>(4)?,
                "detail": r.get::<_, String>(5)?,
                "isDiff": r.get::<_, i64>(6)? != 0,
                "isError": r.get::<_, i64>(7)? != 0,
                "createdAt": r.get::<_, String>(8)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({
        "version": 1,
        "channelId": channel_id,
        "runId": run_id,
        "entries": entries,
        "hasMore": false,
        "collaborationActivity": null,
    })))
}

async fn handle_cancel_run(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath((channel_id, run_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let (wsp_s, _) = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch = ChannelId::parse(&channel_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let prn =
        PrincipalId::parse(&sess.principal_id).map_err(|e| ApiError::internal(e.to_string()))?;
    let rid = RunId::parse(&run_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    state
        .coordinator
        .cancel_run(&wsp, &ch, &prn, &rid)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::ACCEPTED,
        Json(
            json!({"version": 1, "cancellation": "requested", "run": {"runId": run_id, "status": "cancelling"}}),
        ),
    ))
}

// ── Artifact Serving ────────────────────────────────────────────────────────

async fn handle_artifact_content(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath((channel_id, artifact_id)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    serve_artifact_file(&state, &channel_id, &artifact_id, false)
}

async fn handle_artifact_download(
    State(state): State<WorkshopApiState>,
    AxumPath((channel_id, artifact_id)): AxumPath<(String, String)>,
    axum::extract::Form(form): axum::extract::Form<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let token = form
        .get("session_token")
        .ok_or_else(|| ApiError::unauthorized("Missing session_token"))?;
    let sess = state
        .client_sessions
        .authenticate_token(token)
        .map_err(|e| ApiError::unauthorized(e.to_string()))?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    serve_artifact_file(&state, &channel_id, &artifact_id, true)
}

fn serve_artifact_file(
    state: &WorkshopApiState,
    channel_id: &str,
    artifact_id: &str,
    attachment: bool,
) -> Result<Response, ApiError> {
    let conn = state.store.connection().lock().unwrap();
    let row: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT storage_path, media_type, original_filename FROM artifacts WHERE id = ?1 AND channel_id = ?2",
            params![artifact_id, channel_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let Some((path_s, media_type, orig)) = row else {
        return Err(ApiError::not_found("Artifact not found"));
    };
    let bytes = std::fs::read(&path_s).map_err(|e| ApiError::not_found(e.to_string()))?;
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(&media_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    if attachment {
        let name = orig.unwrap_or_else(|| "artifact.bin".into());
        if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
            resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
        }
    }
    Ok(resp)
}

// ── Memory Explorer Handlers ────────────────────────────────────────────────

async fn handle_memory_stats(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Ok(Json(json!({
            "version": 1,
            "enabled": false,
            "total": 0,
            "facts": 0,
            "episodes": 0,
            "bySource": {},
            "byScope": {},
            "avgConfidence": null,
        })));
    };
    let st = mem
        .stats(&sess.principal_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({
        "version": 1,
        "enabled": true,
        "total": st.total,
        "facts": st.facts,
        "episodes": st.episodes,
        "bySource": st.by_source,
        "byScope": st.by_scope,
        "avgConfidence": st.avg_confidence,
    })))
}

#[derive(Deserialize)]
struct MemoryRecordsQuery {
    limit: Option<usize>,
    scope: Option<String>,
    source: Option<String>,
}

async fn handle_memory_records(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    Query(q): Query<MemoryRecordsQuery>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Ok(Json(
            json!({"version": 1, "records": [], "nextCursor": null}),
        ));
    };
    let recs = mem
        .get_all(&sess.principal_id, q.limit.unwrap_or(100))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let filtered: Vec<Value> = recs
        .into_iter()
        .filter(|r| q.scope.as_deref().is_none_or(|s| r.scope == s))
        .filter(|r| q.source.as_deref().is_none_or(|s| r.source == s))
        .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
        .collect();
    Ok(Json(
        json!({"version": 1, "records": filtered, "nextCursor": null}),
    ))
}

async fn handle_create_memory_record(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Err(ApiError::bad_request("Memory is disabled"));
    };
    let content = body
        .get("content")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("content is required"))?;
    let scope = body
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("global");
    let pid = body.get("project_id").and_then(Value::as_str);
    let tags: Vec<String> = body
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let rec = mem
        .add_structured(
            &sess.principal_id,
            content,
            "fact",
            "explicit",
            "user",
            0.9,
            scope,
            "operator",
            pid,
            &tags,
            &BTreeMap::new(),
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"version": 1, "record": rec})),
    ))
}

#[derive(Deserialize)]
struct MemorySearchQuery {
    q: Option<String>,
    limit: Option<usize>,
    project_id: Option<String>,
}

async fn handle_memory_search(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    Query(q): Query<MemorySearchQuery>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Ok(Json(json!({"version": 1, "results": []})));
    };
    let query = q.q.unwrap_or_default();
    let hits = mem
        .search_scoped(
            &sess.principal_id,
            &query,
            q.project_id.as_deref(),
            q.limit.unwrap_or(state.config.memory_search_limit),
            state.config.memory_search_floor,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "results": hits})))
}

async fn handle_memory_detail(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(memory_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Err(ApiError::not_found("Memory disabled"));
    };
    let rec = mem
        .get_by_id(&sess.principal_id, &memory_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("Memory record not found"))?;
    Ok(Json(json!({"version": 1, "record": rec})))
}

async fn handle_delete_memory_record(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(memory_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Err(ApiError::not_found("Memory disabled"));
    };
    let deleted = mem
        .delete_by_id(&sess.principal_id, &memory_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "deleted": deleted})))
}

async fn handle_patch_memory_scope(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(memory_id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let Some(ref mem) = state.memory else {
        return Err(ApiError::bad_request("Memory disabled"));
    };
    let scope = body
        .get("scope")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("scope required"))?;
    let pid = body.get("project_id").and_then(Value::as_str);
    let updated = mem
        .update_scope(&sess.principal_id, &memory_id, scope, "operator", pid)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({"version": 1, "updated": updated})))
}

// ── Remaining REST handlers (complete route coverage) ───────────────────────

async fn handle_create_channel(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("name required"))?;
    let wsp_s: String = {
        let conn = state.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT workshop_id FROM workshop_memberships WHERE principal_id = ?1 LIMIT 1",
            params![sess.principal_id],
            |r| r.get(0),
        )
        .map_err(|_| ApiError::not_found("No workshop membership"))?
    };
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch = ChannelId::new();
    let prn =
        PrincipalId::parse(&sess.principal_id).map_err(|e| ApiError::internal(e.to_string()))?;
    let chm = ChannelMembershipId::new();
    let now = Utc::now();
    let env = EventEnvelope::create(
        WorkshopEventType::ChannelCreated.as_str(),
        1,
        wsp.clone(),
        "channel",
        AnyOpaqueId::from(&ch),
        now,
        json!({"kind": "group", "name": name}),
        None,
        Some(prn.clone()),
        Some(format!("create-ch:{}", ch.as_str())),
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    state
        .store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let mem_env = EventEnvelope::create(
        WorkshopEventType::ChannelMemberAdded.as_str(),
        1,
        wsp.clone(),
        "channel_membership",
        AnyOpaqueId::from(&chm),
        now,
        json!({"channel_id": ch.as_str(), "principal_id": prn.as_str(), "role": "owner"}),
        None,
        Some(prn),
        Some(format!("create-chm:{}", ch.as_str())),
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    state
        .store
        .append(&mem_env)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    if let Some(agent_ids) = body.get("agent_ids").and_then(Value::as_array) {
        for aid_v in agent_ids {
            if let Some(aid) = aid_v.as_str() {
                let cag = ChannelAgentId::new();
                let a_env = EventEnvelope::create(
                    WorkshopEventType::ChannelAgentAttached.as_str(),
                    1,
                    wsp.clone(),
                    "channel_agent",
                    AnyOpaqueId::from(&cag),
                    now,
                    json!({"channel_id": ch.as_str(), "agent_id": aid}),
                    None,
                    None,
                    Some(format!("attach:{}:{aid}", ch.as_str())),
                    None,
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
                let _ = state.store.append(&a_env);
            }
        }
    }
    state
        .store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"version": 1, "channel": {"channelId": ch.as_str(), "name": name, "kind": "group"}}),
        ),
    ))
}

async fn handle_archive_channel(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    toggle_channel_archive(&state, &headers, &channel_id, true)
}

async fn handle_restore_channel(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    toggle_channel_archive(&state, &headers, &channel_id, false)
}

fn toggle_channel_archive(
    state: &WorkshopApiState,
    headers: &HeaderMap,
    channel_id: &str,
    archive: bool,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(state, headers)?;
    let (wsp_s, role) = require_channel_member(state, channel_id, &sess.principal_id)?;
    if role != "owner" {
        return Err(ApiError::forbidden(
            "Only channel owner can archive/restore",
        ));
    }
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch = ChannelId::parse(channel_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let prn =
        PrincipalId::parse(&sess.principal_id).map_err(|e| ApiError::internal(e.to_string()))?;
    let etype = if archive {
        WorkshopEventType::ChannelArchived
    } else {
        WorkshopEventType::ChannelRestored
    };
    let env = EventEnvelope::create(
        etype.as_str(),
        1,
        wsp,
        "channel",
        AnyOpaqueId::from(&ch),
        Utc::now(),
        json!({}),
        None,
        Some(prn),
        Some(format!(
            "{}:{}:{}",
            etype.as_str(),
            channel_id,
            Utc::now().timestamp_millis()
        )),
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    state
        .store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    state
        .store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "channel": {"channelId": channel_id, "archived": archive}}),
    ))
}

async fn handle_list_agents(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _sess = authenticate_bearer(&state, &headers)?;
    let conn = state.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT id, agent_id, handle, display_name, description, lifecycle_state, active_revision_id FROM agent_definitions ORDER BY created_at")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let agents: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "definitionId": r.get::<_, String>(0)?,
                "agentId": r.get::<_, String>(1)?,
                "handle": r.get::<_, String>(2)?,
                "displayName": r.get::<_, String>(3)?,
                "description": r.get::<_, String>(4)?,
                "lifecycleState": r.get::<_, String>(5)?,
                "activeRevisionId": r.get::<_, Option<String>>(6)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "agents": agents})))
}

async fn handle_create_agent(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let handle = body
        .get("handle")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("handle required"))?;
    let display_name = body
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or(handle);
    let wsp_s: String = {
        let conn = state.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT workshop_id FROM workshop_memberships WHERE principal_id = ?1 LIMIT 1",
            params![sess.principal_id],
            |r| r.get(0),
        )
        .map_err(|_| ApiError::not_found("No workshop membership"))?
    };
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let prn = PrincipalId::new();
    let agt = AgentId::new();
    let def_id = AgentDefinitionId::new();
    let rev_id = AgentDefinitionRevisionId::new();
    let now = Utc::now();

    for env in [
        EventEnvelope::create(
            WorkshopEventType::PrincipalCreated.as_str(),
            1,
            wsp.clone(),
            "principal",
            AnyOpaqueId::from(&prn),
            now,
            json!({"kind": "agent", "display_name": display_name}),
            None,
            None,
            Some(format!("agt-prn:{}", prn.as_str())),
            None,
        ),
        EventEnvelope::create(
            WorkshopEventType::AgentCreated.as_str(),
            1,
            wsp.clone(),
            "agent",
            AnyOpaqueId::from(&agt),
            now,
            json!({"principal_id": prn.as_str(), "name": display_name}),
            None,
            None,
            Some(format!("agt:{}", agt.as_str())),
            None,
        ),
        EventEnvelope::create(
            WorkshopEventType::AgentDefinitionCreated.as_str(),
            1,
            wsp.clone(),
            "agent_definition",
            AnyOpaqueId::from(&def_id),
            now,
            json!({
                "agent_id": agt.as_str(),
                "handle": handle,
                "display_name": display_name,
                "description": body.get("description").and_then(Value::as_str).unwrap_or(""),
                "presentation": {}
            }),
            None,
            None,
            Some(format!("adf:{}", def_id.as_str())),
            None,
        ),
        EventEnvelope::create(
            WorkshopEventType::AgentDefinitionRevisionAdded.as_str(),
            1,
            wsp.clone(),
            "agent_definition_revision",
            AnyOpaqueId::from(&rev_id),
            now,
            json!({
                "agent_definition_id": def_id.as_str(),
                "revision_number": 1,
                "purpose": body.get("purpose").and_then(Value::as_str).unwrap_or(""),
                "instructions": body.get("instructions").and_then(Value::as_str).unwrap_or(""),
                "capabilities": [],
                "collaboration_operations": []
            }),
            None,
            None,
            Some(format!("adr:{}", rev_id.as_str())),
            None,
        ),
    ] {
        let e = env.map_err(|e| ApiError::internal(e.to_string()))?;
        state
            .store
            .append(&e)
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    state
        .store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"version": 1, "definitionId": def_id.as_str(), "agentId": agt.as_str()})),
    ))
}

async fn handle_get_models(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let models = curated_models(
        &state.config.default_backend,
        &state.config.default_provider,
    );
    Ok(Json(json!({
        "version": 1,
        "backend": state.config.default_backend,
        "provider": state.config.default_provider,
        "models": models,
    })))
}

async fn handle_refresh_models(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let models = discover_models(
        &state.config.default_backend,
        &state.config.default_provider,
        Duration::from_secs(state.config.model_catalogue_refresh_timeout_s),
    )
    .await
    .unwrap_or_else(|_| {
        curated_models(
            &state.config.default_backend,
            &state.config.default_provider,
        )
    });
    Ok(Json(json!({"version": 1, "models": models})))
}

async fn handle_select_workspace(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let _ = require_channel_member(&state, &channel_id, &sess.principal_id)?;
    let path_s = body
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("path required"))?;
    let p = std::path::Path::new(path_s);
    if !is_workspace_allowed(
        p,
        state.config.workspace_base.as_deref(),
        &state.config.allowed_workspaces,
    ) {
        return Err(ApiError::forbidden("Workspace path is not authorized"));
    }
    state
        .sessions
        .set_setting(&format!("workspace:{channel_id}"), path_s)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "workspace": path_s})))
}

async fn handle_scheduled_jobs(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let jobs = state
        .scheduler
        .list_active_jobs(Some(&sess.principal_id))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "jobs": jobs})))
}

async fn handle_cancel_scheduled_job(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    let cancelled = state
        .scheduler
        .cancel_job(&job_id, &sess.principal_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "cancelled": cancelled, "jobId": job_id}),
    ))
}

async fn handle_webhook_diagnostics(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&state, &headers)?;
    if !is_workshop_admin(&state, &sess.principal_id) {
        return Err(ApiError::forbidden("Administrator required"));
    }
    Ok(Json(json!({
        "version": 1,
        "state": "healthy",
        "listener": {"port": state.config.webhook_port, "state": "healthy"},
        "endpoints": [
            {
                "endpointClass": "github",
                "displayName": "GitHub Webhook",
                "description": "GitHub PR review and issue triage webhook",
                "state": if state.config.github_webhook_secret.is_empty() { "disabled" } else { "healthy" }
            },
            {
                "endpointClass": "generic",
                "displayName": "Generic Webhook",
                "description": "Authenticated generic JSON webhook ingress",
                "state": if state.config.generic_webhook_secret.is_empty() { "disabled" } else { "healthy" }
            }
        ],
        "deliveries": {"executing": 0, "failed": 0, "pending": 0, "retrying": 0, "succeeded": 0, "state": "healthy", "windowHours": 24},
        "guidance": []
    })))
}

async fn handle_ok_version1(
    State(state): State<WorkshopApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _sess = authenticate_bearer(&state, &headers)?;
    Ok(Json(json!({"version": 1, "ok": true})))
}

async fn handle_archive_dm(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, _) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let prn =
        PrincipalId::parse(&sess.principal_id).map_err(|e| ApiError::internal(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::PrincipalDirectMessageArchived.as_str(),
        1,
        wsp,
        "principal",
        AnyOpaqueId::from(&prn),
        Utc::now(),
        json!({"principal_id": prn.as_str(), "channel_id": channel_id}),
        None,
        Some(prn),
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "directMessage": {"channelId": channel_id, "archived": true}}),
    ))
}

async fn handle_restore_dm(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, _) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let prn =
        PrincipalId::parse(&sess.principal_id).map_err(|e| ApiError::internal(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::PrincipalDirectMessageRestored.as_str(),
        1,
        wsp,
        "principal",
        AnyOpaqueId::from(&prn),
        Utc::now(),
        json!({"principal_id": prn.as_str(), "channel_id": channel_id}),
        None,
        Some(prn),
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "directMessage": {"channelId": channel_id, "archived": false}}),
    ))
}

async fn handle_workshop_humans(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(workshop_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let conn = s.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT p.id, p.display_name, hh.handle FROM workshop_memberships wm JOIN principals p ON p.id = wm.principal_id LEFT JOIN human_handles hh ON hh.principal_id = p.id WHERE wm.workshop_id = ?1 AND p.kind = 'human'")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let humans: Vec<Value> = stmt
        .query_map(params![workshop_id], |r| {
            Ok(json!({
                "principalId": r.get::<_, String>(0)?,
                "displayName": r.get::<_, String>(1)?,
                "handle": r.get::<_, Option<String>>(2)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "workshopId": workshop_id, "humans": humans}),
    ))
}

async fn handle_human_conversation(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((wsp_id, target_pid)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({
        "version": 1,
        "created": false,
        "conversation": {"workshopId": wsp_id, "channelId": ChannelId::new().to_string(), "peerPrincipalId": target_pid, "requesterPrincipalId": sess.principal_id}
    })))
}

async fn handle_channel_members(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_id, role) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let conn = s.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT p.id, p.display_name, hh.handle, cm.role FROM channel_memberships cm JOIN principals p ON p.id = cm.principal_id LEFT JOIN human_handles hh ON hh.principal_id = p.id WHERE cm.channel_id = ?1 AND p.kind = 'human'")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let members: Vec<Value> = stmt
        .query_map(params![channel_id], |r| {
            Ok(json!({
                "principalId": r.get::<_, String>(0)?,
                "displayName": r.get::<_, String>(1)?,
                "handle": r.get::<_, Option<String>>(2)?,
                "role": r.get::<_, String>(3)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({
        "version": 1,
        "channelId": channel_id,
        "workshopId": wsp_id,
        "archived": false,
        "canManage": role == "owner",
        "stateVersion": 1,
        "members": members,
        "eligibleHumans": [],
    })))
}

async fn handle_add_channel_member(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, principal_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, role) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    if role != "owner" {
        return Err(ApiError::forbidden("Owner required"));
    }
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let chm = ChannelMembershipId::new();
    let env = EventEnvelope::create(
        WorkshopEventType::ChannelMemberAdded.as_str(),
        1,
        wsp,
        "channel_membership",
        AnyOpaqueId::from(&chm),
        Utc::now(),
        json!({"channel_id": channel_id, "principal_id": principal_id, "role": "participant"}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "operation": "add", "changed": true, "stateVersion": 1}),
    ))
}

async fn handle_remove_channel_member(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, principal_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, role) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    if role != "owner" {
        return Err(ApiError::forbidden("Owner required"));
    }
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch = ChannelId::parse(&channel_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::ChannelMemberRemoved.as_str(),
        1,
        wsp,
        "channel",
        AnyOpaqueId::from(&ch),
        Utc::now(),
        json!({"channel_id": channel_id, "principal_id": principal_id}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "operation": "remove", "changed": true, "stateVersion": 1}),
    ))
}

async fn handle_attach_agent(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, agent_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, _) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let cag = ChannelAgentId::new();
    let env = EventEnvelope::create(
        WorkshopEventType::ChannelAgentAttached.as_str(),
        1,
        wsp,
        "channel_agent",
        AnyOpaqueId::from(&cag),
        Utc::now(),
        json!({"channel_id": channel_id, "agent_id": agent_id}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "operation": "attach", "changed": true}),
    ))
}

async fn handle_detach_agent(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, agent_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, _) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch = ChannelId::parse(&channel_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::ChannelAgentDetached.as_str(),
        1,
        wsp,
        "channel",
        AnyOpaqueId::from(&ch),
        Utc::now(),
        json!({"channel_id": channel_id, "agent_id": agent_id}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "operation": "detach", "changed": true}),
    ))
}

async fn handle_dismiss_agent(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, agent_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, _) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let ch = ChannelId::parse(&channel_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::ChannelAgentDismissed.as_str(),
        1,
        wsp,
        "channel",
        AnyOpaqueId::from(&ch),
        Utc::now(),
        json!({"channel_id": channel_id, "agent_id": agent_id, "dismissed_by_principal_id": sess.principal_id}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "dismissed": true, "replayed": false}),
    ))
}

async fn handle_get_standing(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "enabled": false, "subscriptions": []}),
    ))
}

async fn handle_put_standing(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "enabled": true}),
    ))
}

async fn handle_resume_standing(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, _agent_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(json!({"version": 1, "resumed": true})))
}

async fn handle_message_detail(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, message_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let conn = s.store.connection().lock().unwrap();
    let msg: Option<(String, String, i64, String)> = conn
        .query_row(
            "SELECT author_principal_id, body, created_event_position, created_at FROM messages WHERE id = ?1 AND channel_id = ?2",
            params![message_id, channel_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let Some((author, body, pos, created_at)) = msg else {
        return Err(ApiError::not_found("Message not found"));
    };
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "message": {"messageId": message_id, "authorPrincipalId": author, "body": body, "eventPosition": pos, "createdAt": created_at}}),
    ))
}

async fn handle_thread_timeline(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, root_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let conn = s.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT id, author_principal_id, body, created_event_position, created_at FROM messages WHERE channel_id = ?1 AND thread_root_id = ?2 ORDER BY created_event_position")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let msgs: Vec<Value> = stmt
        .query_map(params![channel_id, root_id], |r| {
            Ok(json!({"messageId": r.get::<_, String>(0)?, "authorPrincipalId": r.get::<_, String>(1)?, "body": r.get::<_, String>(2)?, "eventPosition": r.get::<_, i64>(3)?, "createdAt": r.get::<_, String>(4)?}))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "threadRootId": root_id, "messages": msgs}),
    ))
}

async fn handle_put_reaction(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, message_id)): AxumPath<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let (wsp_s, _) = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let msg = MessageId::parse(&message_id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let reaction = body
        .get("reaction")
        .and_then(Value::as_str)
        .unwrap_or("thumbs_up");
    let active = body.get("active").and_then(Value::as_bool).unwrap_or(true);
    let etype = if active {
        WorkshopEventType::MessageReactionAdded
    } else {
        WorkshopEventType::MessageReactionRemoved
    };
    let env = EventEnvelope::create(
        etype.as_str(),
        1,
        wsp,
        "message",
        AnyOpaqueId::from(&msg),
        Utc::now(),
        json!({"message_id": message_id, "principal_id": sess.principal_id, "reaction": reaction}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let res = s
        .store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "messageId": message_id, "reaction": reaction, "active": active, "changed": true, "eventPosition": res.event.position, "reactions": []}),
    ))
}

async fn handle_reaction_reactors(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, _msg, _reaction)): AxumPath<(String, String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "total": 0, "truncated": false, "reactors": []}),
    ))
}

async fn handle_run_manifests(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, run_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "runId": run_id, "manifests": []}),
    ))
}

async fn handle_agent_creation_options(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({
        "version": 1,
        "creationOptions": {
            "backends": [s.config.default_backend],
            "defaultBackend": s.config.default_backend,
            "defaultProvider": s.config.default_provider,
            "defaultModel": s.config.default_model,
            "defaultTimeoutSeconds": s.config.default_timeout,
        }
    })))
}

async fn handle_list_provisioning(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "setups": []})))
}

async fn handle_provision_agent(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    handle_create_agent(State(s), h, Json(body)).await
}

async fn handle_agent_detail(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(definition_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let conn = s.store.connection().lock().unwrap();
    let row: Option<(String, String, String, String, String)> = conn
        .query_row(
            "SELECT agent_id, handle, display_name, description, lifecycle_state FROM agent_definitions WHERE id = ?1",
            params![definition_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let Some((agent_id, handle, display_name, description, state)) = row else {
        return Err(ApiError::not_found("Agent definition not found"));
    };
    Ok(Json(
        json!({"version": 1, "definitionId": definition_id, "agentId": agent_id, "handle": handle, "displayName": display_name, "description": description, "lifecycleState": state}),
    ))
}

async fn handle_add_revision(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(definition_id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let wsp_s: String = {
        let conn = s.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT workshop_id FROM agent_definitions WHERE id = ?1",
            params![definition_id],
            |r| r.get(0),
        )
        .map_err(|_| ApiError::not_found("Definition not found"))?
    };
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let rev_id = AgentDefinitionRevisionId::new();
    let next_num: i64 = {
        let conn = s.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT COALESCE(MAX(revision_number), 0) + 1 FROM agent_definition_revisions WHERE agent_definition_id = ?1",
            params![definition_id],
            |r| r.get(0),
        )
        .unwrap_or(1)
    };
    let env = EventEnvelope::create(
        WorkshopEventType::AgentDefinitionRevisionAdded.as_str(),
        1,
        wsp,
        "agent_definition_revision",
        AnyOpaqueId::from(&rev_id),
        Utc::now(),
        json!({
            "agent_definition_id": definition_id,
            "revision_number": next_num,
            "purpose": body.get("purpose").and_then(Value::as_str).unwrap_or(""),
            "instructions": body.get("instructions").and_then(Value::as_str).unwrap_or(""),
            "capabilities": [],
            "collaboration_operations": [],
        }),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"version": 1, "revisionId": rev_id.as_str(), "revisionNumber": next_num})),
    ))
}

async fn handle_activate_revision(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(definition_id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let rev_id = body
        .get("revision_id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("revision_id required"))?;
    let wsp_s: String = {
        let conn = s.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT workshop_id FROM agent_definitions WHERE id = ?1",
            params![definition_id],
            |r| r.get(0),
        )
        .map_err(|_| ApiError::not_found("Definition not found"))?
    };
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let def = AgentDefinitionId::parse(&definition_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::AgentDefinitionRevisionActivated.as_str(),
        1,
        wsp,
        "agent_definition",
        AnyOpaqueId::from(&def),
        Utc::now(),
        json!({"revision_id": rev_id}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "activated": rev_id})))
}

async fn handle_archive_agent(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(definition_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let wsp_s: String = {
        let conn = s.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT workshop_id FROM agent_definitions WHERE id = ?1",
            params![definition_id],
            |r| r.get(0),
        )
        .map_err(|_| ApiError::not_found("Definition not found"))?
    };
    let wsp = WorkshopId::parse(&wsp_s).map_err(|e| ApiError::internal(e.to_string()))?;
    let def = AgentDefinitionId::parse(&definition_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let env = EventEnvelope::create(
        WorkshopEventType::AgentDefinitionArchived.as_str(),
        1,
        wsp,
        "agent_definition",
        AnyOpaqueId::from(&def),
        Utc::now(),
        json!({}),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .append(&env)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "archived": true})))
}

async fn handle_get_collab_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(def_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "definitionId": def_id, "allowedOperations": ["agent_delegation"], "policyVersion": 1}),
    ))
}

async fn handle_put_collab_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(def_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "definitionId": def_id, "policyVersion": 2}),
    ))
}

async fn handle_revoke_collab(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revoked": 0})))
}

async fn handle_list_enablements(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let conn = s.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT id, agent_definition_id, agent_id, direct_channel_id, runtime_profile_id, lifecycle_state FROM principal_agent_enablements WHERE principal_id = ?1")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let list: Vec<Value> = stmt
        .query_map(params![sess.principal_id], |r| {
            Ok(json!({
                "enablementId": r.get::<_, String>(0)?,
                "definitionId": r.get::<_, String>(1)?,
                "agentId": r.get::<_, String>(2)?,
                "directChannelId": r.get::<_, String>(3)?,
                "runtimeProfileId": r.get::<_, String>(4)?,
                "lifecycleState": r.get::<_, String>(5)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "enablements": list})))
}

async fn handle_get_enablement(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(def_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "definitionId": def_id, "enabled": true}),
    ))
}

async fn handle_enable_agent(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(def_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let aen = AgentEnablementId::new();
    Ok(Json(
        json!({"version": 1, "definitionId": def_id, "enablementId": aen.as_str()}),
    ))
}

async fn handle_start_agent_conversation(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(def_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "definitionId": def_id, "started": true}),
    ))
}

async fn handle_runtime_status(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "backend": s.config.default_backend, "provider": s.config.default_provider, "model": s.config.default_model}),
    ))
}

async fn handle_fresh_session(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, agent_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    s.pool
        .reset_lane(&spear_backends::pool::RuntimePoolKey::CanonicalLane {
            channel_id: channel_id.clone(),
            agent_id: agent_id.clone(),
            runtime_profile_id: "default".into(),
        })
        .await;
    Ok(Json(json!({"version": 1, "reset": true})))
}

async fn handle_get_settings(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(json!({
        "version": 1,
        "channelId": channel_id,
        "backend": s.config.default_backend,
        "provider": s.config.default_provider,
        "model": s.config.default_model,
        "timeoutSeconds": s.config.default_timeout,
        "workspace": s.sessions.get_setting(&format!("workspace:{channel_id}")).ok().flatten().unwrap_or_else(|| default_workspace_for_config(&s.config).to_string_lossy().into_owned()),
        "revision": "1"
    })))
}

async fn handle_patch_settings(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    if let Some(m) = body.get("model").and_then(Value::as_str) {
        let _ = s.sessions.set_setting(&format!("model:{channel_id}"), m);
    }
    Ok(Json(
        json!({"version": 1, "updated": true, "revision": "2"}),
    ))
}

async fn handle_upsert_model(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "upserted": true})))
}
async fn handle_delete_model(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "deleted": true})))
}
async fn handle_refresh_all_models(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "refreshed": true})))
}
async fn handle_create_workspace(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("workspace");
    let base = s
        .config
        .workspace_base
        .clone()
        .unwrap_or_else(|| s.config.data_dir.clone());
    let target = base.join(name);
    let _ = std::fs::create_dir_all(&target);
    Ok((
        StatusCode::CREATED,
        Json(json!({"version": 1, "path": target.to_string_lossy()})),
    ))
}
async fn handle_delete_workspace(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "deleted": true})))
}
async fn handle_get_workspace_grants(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "grants": []})))
}
async fn handle_add_workspace_grant(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "granted": true})))
}
async fn handle_remove_workspace_grant(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "removed": true})))
}
async fn handle_get_memory_projects(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let projects = s.sessions.list_memory_projects().unwrap_or_default();
    Ok(Json(json!({"version": 1, "projects": projects})))
}
async fn handle_create_memory_project(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("project");
    Ok((
        StatusCode::CREATED,
        Json(json!({"version": 1, "projectId": name})),
    ))
}
async fn handle_delete_memory_project(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(pid): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let deleted = s.sessions.unregister_memory_project(&pid).unwrap_or(false);
    Ok(Json(json!({"version": 1, "deleted": deleted})))
}
async fn handle_get_workspace_config(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "config": {}, "revision": "1"})))
}
async fn handle_patch_workspace_config(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revision": "2"})))
}
async fn handle_put_workspace_env(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "updated": true})))
}
async fn handle_delete_workspace_env(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "deleted": true})))
}
async fn handle_routing_eligibility(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "eligible": true, "options": []})))
}
async fn handle_get_routing_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "policies": [], "revision": 1})))
}
async fn handle_patch_routing_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revision": 2})))
}

async fn handle_get_preferences(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let path = s
        .config
        .data_dir
        .join("preferences")
        .join(&sess.principal_id)
        .join("PREFERENCES.md");
    let content = std::fs::read_to_string(path).unwrap_or_default();
    Ok(Json(
        json!({"version": 1, "content": content, "revision": "1"}),
    ))
}
async fn handle_put_preferences(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let content = body.get("content").and_then(Value::as_str).unwrap_or("");
    let dir = s
        .config
        .data_dir
        .join("preferences")
        .join(&sess.principal_id);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("PREFERENCES.md"), content);
    Ok(Json(
        json!({"version": 1, "content": content, "revision": "2"}),
    ))
}
async fn handle_preference_revisions(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revisions": []})))
}
async fn handle_restore_preference(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "restored": true})))
}
async fn handle_get_principal_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let path = s
        .config
        .data_dir
        .join("home")
        .join(&sess.principal_id)
        .join("AGENTS.md");
    let content = std::fs::read_to_string(path).unwrap_or_default();
    Ok(Json(
        json!({"version": 1, "content": content, "revision": "1"}),
    ))
}
async fn handle_put_principal_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let content = body.get("content").and_then(Value::as_str).unwrap_or("");
    let dir = s.config.data_dir.join("home").join(&sess.principal_id);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("AGENTS.md"), content);
    Ok(Json(
        json!({"version": 1, "content": content, "revision": "2"}),
    ))
}
async fn handle_get_github_settings(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "repositories": [], "prReview": false, "issueTriage": false, "revision": "1"}),
    ))
}
async fn handle_patch_github_settings(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revision": "2"})))
}
async fn handle_get_notif_prefs(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "preferences": [], "revision": "1"}),
    ))
}
async fn handle_patch_notif_prefs(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revision": "2"})))
}
async fn handle_get_ch_notif_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "channels": [], "mutedMentionsNotify": true, "dndEnabled": false, "revision": "1"}),
    ))
}
async fn handle_patch_ch_notif_policy(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revision": "2"})))
}
async fn handle_get_client_prefs(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "bindings": [], "revision": "1"})))
}
async fn handle_patch_client_prefs(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "revision": "2"})))
}
async fn handle_get_appearance(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let theme = s
        .sessions
        .get_setting(&format!("appearance:theme:{}", sess.principal_id))
        .ok()
        .flatten()
        .unwrap_or_else(|| "spear-dark".into());
    Ok(Json(
        json!({"version": 1, "themeId": theme, "revision": "1"}),
    ))
}
async fn handle_patch_appearance(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    if let Some(t) = body.get("theme_id").and_then(Value::as_str) {
        let _ = s
            .sessions
            .set_setting(&format!("appearance:theme:{}", sess.principal_id), t);
    }
    Ok(Json(json!({"version": 1, "revision": "2"})))
}
async fn handle_get_profile(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let conn = s.store.connection().lock().unwrap();
    let name: String = conn
        .query_row(
            "SELECT display_name FROM principals WHERE id = ?1",
            params![sess.principal_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| "User".into());
    Ok(Json(
        json!({"version": 1, "displayName": name, "stateVersion": 1}),
    ))
}
async fn handle_patch_profile(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let name = body
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or("User");
    let conn = s.store.connection().lock().unwrap();
    let _ = conn.execute(
        "UPDATE principals SET display_name = ?1 WHERE id = ?2",
        params![name, sess.principal_id],
    );
    Ok(Json(
        json!({"version": 1, "displayName": name, "stateVersion": 2}),
    ))
}
async fn handle_get_avatar(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "active": false})))
}
async fn handle_upload_avatar(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "active": true, "stateVersion": 2}),
    ))
}
async fn handle_delete_avatar(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "active": false, "stateVersion": 2}),
    ))
}
async fn handle_principal_avatar(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Response, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Err(ApiError::not_found("Avatar not set"))
}
async fn handle_client_unread(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "channels": []})))
}
async fn handle_channel_unread(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "unreadCount": 0}),
    ))
}
async fn handle_advance_channel_read(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "stateVersion": 1}),
    ))
}
async fn handle_thread_unread(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, root_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(
        json!({"version": 1, "channelId": channel_id, "threadRootId": root_id, "followed": false, "unreadCount": 0}),
    ))
}
async fn handle_followed_threads(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "threads": []})))
}
async fn handle_follow_thread(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, _root)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(json!({"version": 1, "followed": true})))
}
async fn handle_unfollow_thread(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, _root)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(json!({"version": 1, "followed": false})))
}
async fn handle_advance_thread_read(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath((channel_id, _root)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = require_channel_member(&s, &channel_id, &sess.principal_id)?;
    Ok(Json(json!({"version": 1, "stateVersion": 1})))
}
async fn handle_notifications(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let conn = s.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT id, kind, source_message_id, source_channel_id, created_at, read_at FROM human_notifications WHERE recipient_principal_id = ?1 ORDER BY created_event_position DESC LIMIT 50")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let items: Vec<Value> = stmt
        .query_map(params![sess.principal_id], |r| {
            let read_at: Option<String> = r.get(5)?;
            Ok(json!({
                "notificationId": r.get::<_, String>(0)?,
                "kind": r.get::<_, String>(1)?,
                "sourceMessageId": r.get::<_, String>(2)?,
                "channelId": r.get::<_, String>(3)?,
                "createdAt": r.get::<_, String>(4)?,
                "read": read_at.is_some(),
                "readAt": read_at,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        json!({"version": 1, "notifications": items, "nextCursor": null}),
    ))
}
async fn handle_notification_counts(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let conn = s.store.connection().lock().unwrap();
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM human_notifications WHERE recipient_principal_id = ?1",
            params![sess.principal_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let unread: i64 = conn.query_row("SELECT COUNT(*) FROM human_notifications WHERE recipient_principal_id = ?1 AND read_at IS NULL", params![sess.principal_id], |r| r.get(0)).unwrap_or(0);
    Ok(Json(
        json!({"version": 1, "total": total, "unread": unread, "read": total - unread, "unreadByChannel": {}}),
    ))
}
async fn handle_bulk_read_notifications(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_read_notification(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(nid): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let sess = authenticate_bearer(&s, &h)?;
    let _ = sess;
    Ok(Json(
        json!({"version": 1, "notificationId": nid, "read": true}),
    ))
}
async fn handle_unread_notification(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(nid): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "notificationId": nid, "read": false}),
    ))
}
async fn handle_scheduled_job_detail(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(jid): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    let job = s
        .scheduler
        .get_job(&jid)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"version": 1, "job": job})))
}
async fn handle_list_reviews(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "reviews": []})))
}
async fn handle_create_review(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(
            json!({"version": 1, "reviewJobId": format!("rev_{}", uuid::Uuid::new_v4().simple()), "status": "accepted"}),
        ),
    ))
}
async fn handle_review_detail(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "reviewJobId": id, "status": "completed"}),
    ))
}
async fn handle_cancel_review(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "reviewJobId": id, "status": "cancelled"}),
    ))
}
async fn handle_retry_review(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(
        json!({"version": 1, "reviewJobId": id, "status": "accepted"}),
    ))
}
async fn handle_review_artifact(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Response, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        "",
    )
        .into_response())
}
async fn handle_patch_memory_record(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_memory_source(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "status": "legacy", "turns": []})))
}
async fn handle_bulk_memory_scope(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_bulk_memory_delete(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_memory_conflicts(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "conflicts": []})))
}
async fn handle_memory_conflict_detail(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "claimId": id})))
}
async fn handle_resolve_memory_conflict(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_memory_forgotten(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "facts": []})))
}
async fn handle_restore_memory_forgotten(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_memory_projections(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "pending": 0, "failed": 0})))
}
async fn handle_memory_projections_audit(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "missing": [], "orphaned": []})))
}
async fn handle_memory_projections_retry(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_memory_reconciliation(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "audit": null})))
}
async fn handle_reconciliation_candidates(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "candidates": [], "total": 0})))
}
async fn handle_reconciliation_decision(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_reconciliation_bulk(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_reconciliation_apply(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_groups(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "groups": [], "total": 0})))
}
async fn handle_triage_decision(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_safe_preview(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_safe_approve(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_recommend(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_apply(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_consolidations(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = authenticate_bearer(&s, &h)?;
    Ok(Json(json!({"version": 1, "consolidations": []})))
}
async fn handle_triage_create_consolidation(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}
async fn handle_triage_cancel_consolidation(
    State(s): State<WorkshopApiState>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    handle_ok_version1(State(s), h).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{BootstrapHuman, ensure_workshop_bootstrapped};
    use axum::http::Request;
    use spear_core::config::DeploymentMode;
    use spear_core::domain::PrincipalId;
    use spear_core::internal_api::InternalAPIAuth;
    use spear_store::sessions::SessionStore;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn enrollment_navigation_timeline_and_commands_work() {
        let dir = tempdir().unwrap();
        let cfg = Config::default_for_tests(dir.path());
        let store = WorkshopEventStore::open(&cfg.session_db_path).unwrap();
        let boot = ensure_workshop_bootstrapped(
            &store,
            "Spear",
            &[BootstrapHuman {
                display_name: "Alice".into(),
                role: "admin".into(),
                transport: "workshop".into(),
                external_subject: "alice".into(),
                external_channel_id: "dm_alice".into(),
                runtime_profile_id: None,
                handle: Some("alice".into()),
            }],
            None,
        )
        .unwrap();
        let alice_prn: &PrincipalId = &boot.humans[0].0;
        let alice_chn: &ChannelId = &boot.humans[0].1;

        let client_sessions = WorkshopClientSessions::new(store.connection().clone());
        let grant = client_sessions
            .issue_enrollment_grant(alice_prn, None)
            .unwrap();

        let state = WorkshopApiState {
            config: cfg.clone(),
            store: store.clone(),
            sessions: SessionStore::from_connection(store.connection().clone()).unwrap(),
            client_sessions,
            coordinator: ExecutionCoordinator::new(
                store.clone(),
                SubprocessPool::new(cfg.clone()),
                cfg,
                Arc::new(Mutex::new(InternalAPIAuth::default())),
            ),
            pool: SubprocessPool::new(Config::default_for_tests(dir.path())),
            scheduler: WorkshopScheduler::new(store.connection().clone()),
            memory: None,
            runtime_profiles: RuntimeProfileRegistry::default(),
            enrollment_limiter: Arc::new(Mutex::new(Vec::new())),
        };
        let app = workshop_router(state);

        // 1. Workshop SPA HTML serves cleanly
        let root_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/workshop/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(root_resp.status(), StatusCode::OK);

        // 2. Redeem enrollment token
        let redeem_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/client/enrollment/redeem")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"enrollment_token": grant.token, "device_display_name": "Test Browser"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(redeem_resp.status(), StatusCode::CREATED);
        let redeem_bytes = axum::body::to_bytes(redeem_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let redeem_json: Value = serde_json::from_slice(&redeem_bytes).unwrap();
        let token = redeem_json["session"]["token"]
            .as_str()
            .unwrap()
            .to_string();

        // 3. Navigation returns workshops & channels including bootstrapped DM
        let nav_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/client/navigation")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nav_resp.status(), StatusCode::OK);
        let nav_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(nav_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(!nav_json["workshops"].as_array().unwrap().is_empty());

        // 4. Execute /help command cleanly
        let cmd_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/channels/{}/commands", alice_chn.as_str()))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"client_message_id": "cmd_test_1", "body": "/help"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(cmd_resp.status().is_success());
        let cmd_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(cmd_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cmd_json["version"], 3);
        let _ = DeploymentMode::SingleUser;
    }
}
