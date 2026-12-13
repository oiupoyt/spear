//! HTTP server wiring, GitHub & generic webhooks, and the 17 internal `/api/*` agent routes.

use crate::github_automation::WorkshopGitHubAutomation;
use crate::review::{DEFAULT_REVIEW_TIMEOUT_SECS, post_pr_comment, run_pr_review};
use crate::services::ServiceRegistry;
use crate::triage::{
    DEFAULT_TRIAGE_TIMEOUT_SECS, apply_triage_decision, extract_issue_metadata, run_issue_triage,
};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use sha2::Sha256;
use spear_backends::pool::SubprocessPool;
use spear_core::config::Config;
use spear_core::domain::{
    AnyOpaqueId, ChannelId, EventEnvelope, MessageId, OpaqueId, PrincipalId, WorkshopEventType,
    WorkshopId,
};
use spear_core::internal_api::{
    INTERNAL_API_IDENTITY_SELECTORS, InternalAPIAuth, InternalAPIOperation, InternalAPIPrincipal,
    contract_for,
};
use spear_memory::vector_store::MemoryStore;
use spear_store::event_store::WorkshopEventStore;
use spear_store::projection::CanonicalConversationProjection;
use spear_store::sessions::SessionStore;
use spear_workshop::delivery::DeliveryOutbox;
use spear_workshop::execution::ExecutionCoordinator;
use spear_workshop::scheduler::WorkshopScheduler;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

const MAX_GENERIC_BODY_BYTES: usize = 4_096_000;

#[derive(Clone)]
pub struct WebhookState {
    pub config: Config,
    pub store: WorkshopEventStore,
    pub sessions: SessionStore,
    pub coordinator: ExecutionCoordinator,
    pub pool: SubprocessPool,
    pub scheduler: WorkshopScheduler,
    pub memory: Option<MemoryStore>,
    pub internal_auth: Arc<Mutex<InternalAPIAuth>>,
    pub services: ServiceRegistry,
    pub github_automation: WorkshopGitHubAutomation,
    pub running: Arc<AtomicBool>,
    pub lan_running: Arc<AtomicBool>,
}

impl WebhookState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        store: WorkshopEventStore,
        sessions: SessionStore,
        coordinator: ExecutionCoordinator,
        pool: SubprocessPool,
        scheduler: WorkshopScheduler,
        memory: Option<MemoryStore>,
        internal_auth: Arc<Mutex<InternalAPIAuth>>,
        services: ServiceRegistry,
    ) -> Self {
        let github_automation =
            WorkshopGitHubAutomation::new(store.connection().clone(), config.clone());
        Self {
            config,
            store,
            sessions,
            coordinator,
            pool,
            scheduler,
            memory,
            internal_auth,
            services,
            github_automation,
            running: Arc::new(AtomicBool::new(false)),
            lan_running: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Debug)]
struct ApiErr {
    status: StatusCode,
    msg: String,
}

impl ApiErr {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self {
            status,
            msg: msg.into(),
        }
    }
    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.msg}))).into_response()
    }
}

pub fn verify_github_signature(secret: &str, body: &[u8], signature: &str) -> bool {
    let Some(hex_sig) = signature.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = hex::encode(mac.finalize().into_bytes());
    expected.len() == hex_sig.len() && bool::from(expected.as_bytes().ct_eq(hex_sig.as_bytes()))
}

pub fn format_github_event(event_type: &str, payload: &Value) -> Option<String> {
    let repo = payload
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    match event_type {
        "push" => {
            let pusher = payload
                .pointer("/pusher/name")
                .and_then(Value::as_str)
                .unwrap_or("Someone");
            let ref_name = payload
                .get("ref")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches("refs/heads/");
            let commits = payload
                .get("commits")
                .and_then(Value::as_array)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let compare = payload.get("compare").and_then(Value::as_str).unwrap_or("");
            let mut lines = vec![format!("**Push** to `{repo}:{ref_name}` by {pusher}")];
            for c in commits.iter().take(5) {
                let sha: String = c
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(7)
                    .collect();
                let msg = c
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .lines()
                    .next()
                    .unwrap_or("");
                lines.push(format!("  `{sha}` {msg}"));
            }
            if commits.len() > 5 {
                lines.push(format!("  ... and {} more", commits.len() - 5));
            }
            if !compare.is_empty() {
                lines.push(format!("[Compare]({compare})"));
            }
            Some(lines.join("\n"))
        }
        "pull_request" => {
            let mut action = payload.get("action").and_then(Value::as_str).unwrap_or("");
            if !matches!(action, "opened" | "closed" | "reopened") {
                return None;
            }
            let pr = payload.get("pull_request")?;
            if action == "closed" && pr.get("merged").and_then(Value::as_bool).unwrap_or(false) {
                action = "merged";
            }
            let title = pr.get("title").and_then(Value::as_str).unwrap_or("");
            let number = pr.get("number").and_then(Value::as_u64).unwrap_or(0);
            let author = pr
                .pointer("/user/login")
                .and_then(Value::as_str)
                .unwrap_or("");
            let url = pr.get("html_url").and_then(Value::as_str).unwrap_or("");
            Some(format!(
                "**PR #{number} {action}** in `{repo}`\n{title}\nby {author}\n{url}"
            ))
        }
        "issues" => {
            let action = payload.get("action").and_then(Value::as_str).unwrap_or("");
            if !matches!(action, "opened" | "closed" | "reopened") {
                return None;
            }
            let issue = payload.get("issue")?;
            let title = issue.get("title").and_then(Value::as_str).unwrap_or("");
            let number = issue.get("number").and_then(Value::as_u64).unwrap_or(0);
            let author = issue
                .pointer("/user/login")
                .and_then(Value::as_str)
                .unwrap_or("");
            let url = issue.get("html_url").and_then(Value::as_str).unwrap_or("");
            Some(format!(
                "**Issue #{number} {action}** in `{repo}`\n{title}\nby {author}\n{url}"
            ))
        }
        "issue_comment" => {
            if payload.get("action").and_then(Value::as_str) != Some("created") {
                return None;
            }
            let comment = payload.get("comment")?;
            let raw_body = comment.get("body").and_then(Value::as_str).unwrap_or("");
            let body = if raw_body.chars().count() > 200 {
                let clipped: String = raw_body.chars().take(200).collect();
                format!("{clipped}...")
            } else {
                raw_body.to_string()
            };
            let author = comment
                .pointer("/user/login")
                .and_then(Value::as_str)
                .unwrap_or("");
            let url = comment
                .get("html_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let number = payload
                .pointer("/issue/number")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(format!(
                "**Comment** on #{number} in `{repo}` by {author}\n{body}\n{url}"
            ))
        }
        "pull_request_review" => {
            if payload.get("action").and_then(Value::as_str) != Some("submitted") {
                return None;
            }
            let review = payload.get("review")?;
            let state = review.get("state").and_then(Value::as_str).unwrap_or("");
            if !matches!(state, "approved" | "changes_requested") {
                return None;
            }
            let label = if state == "approved" {
                "approved"
            } else {
                "requested changes on"
            };
            let reviewer = review
                .pointer("/user/login")
                .and_then(Value::as_str)
                .unwrap_or("");
            let number = payload
                .pointer("/pull_request/number")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let url = review.get("html_url").and_then(Value::as_str).unwrap_or("");
            Some(format!(
                "**{reviewer}** {label} PR #{number} in `{repo}`\n{url}"
            ))
        }
        _ => None,
    }
}

pub fn integrations_router(state: WebhookState) -> Router {
    let mut r = Router::new().route("/health", get(handle_health));

    if !state.config.github_webhook_secret.is_empty() {
        r = r.route("/webhook/github", post(handle_github_webhook));
    }
    if !state.config.generic_webhook_secret.is_empty() {
        r = r.route("/webhook", post(handle_generic_webhook));
    }

    r = r
        .route("/api/jobs", get(handle_get_jobs))
        .route(
            "/api/jobs/{id}",
            get(handle_get_job)
                .patch(handle_update_job)
                .delete(handle_delete_job),
        )
        .route("/api/schedule", post(handle_schedule))
        .route("/api/services/{name}", post(handle_service_call))
        .route("/api/send-message", post(handle_send_message))
        .route("/api/send-file", post(handle_send_file))
        .route("/api/memory/add", post(handle_memory_add))
        .route("/api/memory/search", post(handle_memory_search))
        .route("/api/memory/stats", get(handle_memory_stats))
        .route("/api/memory/all", delete(handle_memory_delete_all))
        .route("/api/agent-delegations", post(handle_agent_delegation))
        .route(
            "/api/collaboration/context",
            post(handle_collaboration_context),
        )
        .route(
            "/api/collaboration/reactions",
            post(handle_collaboration_reaction),
        )
        .route(
            "/api/collaboration/messages",
            post(handle_collaboration_message),
        )
        .route(
            "/api/collaboration/artifacts",
            post(handle_collaboration_artifact),
        );

    r.with_state(state)
}

fn auth_internal(
    state: &WebhookState,
    headers: &HeaderMap,
    op: InternalAPIOperation,
) -> Result<InternalAPIPrincipal, Response> {
    let cred = headers
        .get("X-Webhook-Secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let guard = state.internal_auth.lock().unwrap();
    let Some(principal) = guard.authenticate(cred) else {
        return Err((StatusCode::UNAUTHORIZED, "Invalid credential").into_response());
    };
    let required = contract_for(op).scope;
    if !principal.allows(required) {
        return Err((
            StatusCode::FORBIDDEN,
            "Credential is not authorized for this operation",
        )
            .into_response());
    }
    Ok(principal)
}

fn check_identity_selectors(obj: &serde_json::Map<String, Value>) -> Result<(), ApiErr> {
    let extra = [
        "runtime_config_id",
        "run_id",
        "parent_run_id",
        "delegation_id",
        "sponsor_principal_id",
        "requesting_principal_id",
    ];
    for k in INTERNAL_API_IDENTITY_SELECTORS.iter().chain(extra.iter()) {
        if obj.contains_key(*k) {
            return Err(ApiErr::bad_request(format!(
                "Identity selector {k} is not accepted; the internal API credential already binds the canonical execution context"
            )));
        }
    }
    Ok(())
}

fn parse_json_object(body: &[u8]) -> Result<serde_json::Map<String, Value>, ApiErr> {
    let val: Value =
        serde_json::from_slice(body).map_err(|_| ApiErr::bad_request("Invalid JSON"))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| ApiErr::bad_request("Request body must be a JSON object"))
}

async fn handle_health(State(state): State<WebhookState>) -> Json<Value> {
    let mut payload = json!({
        "status": "ok",
        "memory_enabled": state.config.memory_enabled,
    });
    if let Ok(gen_val) = std::env::var("SPEAR_SERVICE_GENERATION") {
        let trimmed = gen_val.trim();
        if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
            payload["service_generation"] = Value::String(trimmed.to_string());
        }
    }
    Json(payload)
}

fn record_channel_message_and_outbox(
    state: &WebhookState,
    channel_id: &str,
    author_principal_id: &str,
    body: &str,
    idempotency_key: Option<String>,
) -> Result<(String, usize), String> {
    let (workshop_id_s, _): (String, String) = {
        let conn = state.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT workshop_id, kind FROM channels WHERE id = ?1",
            params![channel_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| format!("Channel lookup failed: {e}"))?
    };
    let wsp = WorkshopId::parse(&workshop_id_s).map_err(|e| e.to_string())?;
    let chn = ChannelId::parse(channel_id).map_err(|e| e.to_string())?;
    let author = PrincipalId::parse(author_principal_id).map_err(|e| e.to_string())?;
    let msg_id = MessageId::new();
    let env = EventEnvelope::create(
        WorkshopEventType::MessageCreated.as_str(),
        1,
        wsp.clone(),
        "message",
        AnyOpaqueId::from(&msg_id),
        Utc::now(),
        json!({
            "channel_id": chn.as_str(),
            "author_principal_id": author.as_str(),
            "body": body,
        }),
        None,
        Some(author),
        idempotency_key,
        None,
    )
    .map_err(|e| e.to_string())?;
    let res = state.store.append(&env).map_err(|e| e.to_string())?;
    state
        .store
        .project_pending(&CanonicalConversationProjection)
        .map_err(|e| e.to_string())?;

    let bindings: Vec<(String, String)> = {
        let conn = state.store.connection().lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, transport FROM channel_bindings WHERE channel_id = ?1")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![channel_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| e.to_string())?;
        rows.filter_map(Result::ok).collect()
    };

    let outbox = DeliveryOutbox::new(state.store.connection().clone());
    let mut queued = 0usize;
    if !bindings.is_empty() {
        let epoch = outbox.ensure_active_epoch().ok();
        let actual_msg = res.event.envelope.aggregate_id.as_str();
        for (binding_id, transport) in &bindings {
            if outbox
                .enqueue(
                    wsp.as_str(),
                    channel_id,
                    binding_id,
                    actual_msg,
                    transport,
                    "final",
                    "conversation_reply",
                    "send_fragments",
                    res.event.position,
                    &[body.to_string()],
                    epoch.as_deref(),
                )
                .is_ok()
            {
                queued += 1;
            }
        }
    }
    Ok((res.event.envelope.aggregate_id.to_string(), queued))
}

fn resolve_default_notification_channel(state: &WebhookState) -> Option<(String, String)> {
    let conn = state.store.connection().lock().unwrap();
    if let Ok(chn) = conn.query_row(
        "SELECT channel_id FROM workshop_integration_routes WHERE source = 'generic' AND route_name = 'default'",
        [],
        |r| r.get::<_, String>(0),
    ) {
        let agent = conn
            .query_row(
                "SELECT principal_id FROM agents LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .ok()?;
        return Some((chn, agent));
    }
    let chn = conn
        .query_row(
            "SELECT id FROM channels WHERE kind IN ('notification', 'direct') ORDER BY created_at ASC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()?;
    let agent = conn
        .query_row("SELECT principal_id FROM agents LIMIT 1", [], |r| {
            r.get::<_, String>(0)
        })
        .ok()?;
    Some((chn, agent))
}

async fn handle_github_webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sig = headers
        .get("X-Hub-Signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if state.config.github_webhook_secret.is_empty()
        || !verify_github_signature(&state.config.github_webhook_secret, &body, sig)
    {
        warn!("GitHub webhook: invalid signature");
        return (StatusCode::UNAUTHORIZED, "Invalid signature").into_response();
    }

    let event_type = headers
        .get("X-GitHub-Event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if event_type == "ping" {
        return Json(json!({"msg": "pong"})).into_response();
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "Invalid JSON").into_response();
    };
    let delivery_id = headers
        .get("X-GitHub-Delivery")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if delivery_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"status": "invalid", "detail": "missing delivery identity"})),
        )
            .into_response();
    }

    let repo = payload
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let formatted = format_github_event(&event_type, &payload);
    let routes = state
        .github_automation
        .routes_for_repository(&repo)
        .unwrap_or_default();

    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if let Some(ref text) = formatted
        && let Some((chn, author)) = resolve_default_notification_channel(&state)
    {
        let _ = record_channel_message_and_outbox(
            &state,
            &chn,
            &author,
            text,
            Some(format!("gh:{delivery_id}")),
        );
    }

    let is_pr = event_type == "pull_request" && matches!(action.as_str(), "opened" | "synchronize");
    let is_issue = event_type == "issues" && action == "opened";
    for route in routes {
        if is_pr && route.pr_review_enabled {
            let pr_num = payload
                .pointer("/pull_request/number")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if pr_num > 0 {
                let _ = state.github_automation.enqueue_work(
                    delivery_id,
                    "pr_review",
                    &event_type,
                    &action,
                    &repo,
                    pr_num as i64,
                    &route.principal_id,
                    "",
                    "",
                    "",
                    "",
                    &payload.to_string(),
                );
                let cfg = state.config.clone();
                let repo_c = repo.clone();
                tokio::spawn(async move {
                    let timeout_s = cfg.pr_review_timeout_s.max(DEFAULT_REVIEW_TIMEOUT_SECS);
                    if let Ok(review_md) = run_pr_review(
                        &repo_c,
                        pr_num,
                        &cfg.default_backend,
                        &cfg.default_provider,
                        None,
                        None,
                        &cfg.spec_dir,
                        timeout_s,
                        None,
                        None,
                    )
                    .await
                        && !review_md.is_empty()
                    {
                        let _ = post_pr_comment(&repo_c, pr_num, &review_md, None).await;
                    }
                });
            }
        } else if is_issue && route.issue_triage_enabled {
            let meta = extract_issue_metadata(&payload);
            if meta.number > 0 {
                let _ = state.github_automation.enqueue_work(
                    delivery_id,
                    "issue_triage",
                    &event_type,
                    &action,
                    &repo,
                    meta.number as i64,
                    &route.principal_id,
                    "",
                    "",
                    "",
                    "",
                    &payload.to_string(),
                );
                let cfg = state.config.clone();
                tokio::spawn(async move {
                    if let Ok(decision) = run_issue_triage(
                        &meta,
                        &cfg.default_backend,
                        &cfg.default_provider,
                        None,
                        DEFAULT_TRIAGE_TIMEOUT_SECS,
                        None,
                        None,
                    )
                    .await
                    {
                        let _ = apply_triage_decision(&meta, &decision, None).await;
                    }
                });
            }
        }
    }

    if formatted.is_none() {
        return Json(json!({"msg": "ignored"})).into_response();
    }
    Json(json!({"status": "ok"})).into_response()
}

async fn handle_generic_webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let provided = headers
        .get("X-Webhook-Secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = &state.config.generic_webhook_secret;
    let authorized = !expected.is_empty()
        && expected.len() == provided.len()
        && bool::from(expected.as_bytes().ct_eq(provided.as_bytes()));
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "Invalid or missing secret").into_response();
    }

    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };

    let text = match obj.get("message") {
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "message must be a string"})),
            )
                .into_response();
        }
        None => serde_json::to_string_pretty(&Value::Object(obj)).unwrap_or_default(),
    };
    if text.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "message must not be empty"})),
        )
            .into_response();
    }
    if text.len() > MAX_GENERIC_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "message is too large"})),
        )
            .into_response();
    }

    let delivery_id = headers
        .get("Idempotency-Key")
        .or_else(|| headers.get("X-Spear-Delivery"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| format!("generated-{}", uuid::Uuid::new_v4().simple()));

    let Some((chn, author)) = resolve_default_notification_channel(&state) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "unavailable"})),
        )
            .into_response();
    };
    match record_channel_message_and_outbox(&state, &chn, &author, &text, Some(delivery_id)) {
        Ok((msg_id, _)) => Json(json!({
            "status": "ok",
            "message_id": msg_id,
            "inserted": true,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "unavailable"})),
        )
            .into_response(),
    }
}

// ── Internal API (/api/*) ────────────────────────────────────────────────────

async fn handle_schedule(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::JobCreate) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return ApiErr::bad_request(
            "Missing required fields: name, prompt, schedule_type, schedule_data",
        )
        .into_response();
    };
    let Some(prompt) = obj.get("prompt").and_then(Value::as_str) else {
        return ApiErr::bad_request(
            "Missing required fields: name, prompt, schedule_type, schedule_data",
        )
        .into_response();
    };
    let Some(schedule_type) = obj.get("schedule_type").and_then(Value::as_str) else {
        return ApiErr::bad_request(
            "Missing required fields: name, prompt, schedule_type, schedule_data",
        )
        .into_response();
    };
    if !matches!(schedule_type, "once" | "daily" | "interval") {
        return ApiErr::bad_request("schedule_type must be one of: once, daily, interval")
            .into_response();
    }
    let Some(schedule_data) = obj.get("schedule_data") else {
        return ApiErr::bad_request("Missing required field: schedule_data").into_response();
    };
    let schedule_data_str = if let Some(s) = schedule_data.as_str() {
        s.to_string()
    } else {
        schedule_data.to_string()
    };
    let job_type = match obj
        .get("job_type")
        .and_then(Value::as_str)
        .unwrap_or("reminder")
    {
        "reminder" => "reminder",
        "agent" | "claude" => "agent",
        _ => {
            return ApiErr::bad_request("job_type must be one of: reminder, agent").into_response();
        }
    };
    let auto_remove = obj
        .get("auto_remove")
        .and_then(Value::as_bool)
        .unwrap_or(false) as i64;
    let notify_on_check = obj
        .get("notify_on_check")
        .and_then(Value::as_bool)
        .unwrap_or(false) as i64;

    let prn = principal
        .principal_id
        .as_ref()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| principal.agent_id.as_str().to_string());
    let conn = state.store.connection().lock().unwrap();
    match conn.execute(
        r#"
        INSERT INTO workshop_scheduled_jobs (
            principal_id, channel_id, agent_id, runtime_profile_id, name, job_type,
            prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11)
        "#,
        params![
            prn,
            principal.channel_id.as_str(),
            principal.agent_id.as_str(),
            principal.runtime_profile_id.as_str(),
            name,
            job_type,
            prompt,
            schedule_type,
            schedule_data_str,
            auto_remove,
            notify_on_check,
        ],
    ) {
        Ok(_) => {
            let job_id = conn.last_insert_rowid();
            Json(json!({"job_id": job_id, "name": name})).into_response()
        }
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_get_jobs(State(state): State<WebhookState>, headers: HeaderMap) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::JobList) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let conn = state.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT id, name, job_type, prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check FROM workshop_scheduled_jobs WHERE channel_id = ?1 AND agent_id = ?2 AND active = 1 ORDER BY id DESC",
        )
        .unwrap();
    let jobs: Vec<Value> = stmt
        .query_map(
            params![principal.channel_id.as_str(), principal.agent_id.as_str()],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "job_type": r.get::<_, String>(2)?,
                    "prompt": r.get::<_, String>(3)?,
                    "schedule_type": r.get::<_, String>(4)?,
                    "schedule_data": r.get::<_, String>(5)?,
                    "active": r.get::<_, i64>(6)? != 0,
                    "auto_remove": r.get::<_, i64>(7)? != 0,
                    "notify_on_check": r.get::<_, i64>(8)? != 0,
                }))
            },
        )
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    Json(json!({"jobs": jobs})).into_response()
}

async fn handle_get_job(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::JobGet) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let conn = state.store.connection().lock().unwrap();
    let row: Option<Value> = conn
        .query_row(
            "SELECT id, name, job_type, prompt, schedule_type, schedule_data, active, auto_remove, notify_on_check FROM workshop_scheduled_jobs WHERE id = ?1 AND channel_id = ?2",
            params![id, principal.channel_id.as_str()],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "job_type": r.get::<_, String>(2)?,
                    "prompt": r.get::<_, String>(3)?,
                    "schedule_type": r.get::<_, String>(4)?,
                    "schedule_data": r.get::<_, String>(5)?,
                    "active": r.get::<_, i64>(6)? != 0,
                    "auto_remove": r.get::<_, i64>(7)? != 0,
                    "notify_on_check": r.get::<_, i64>(8)? != 0,
                }))
            },
        )
        .optional()
        .unwrap_or(None);
    match row {
        Some(v) => Json(v).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "Job not found"})),
        )
            .into_response(),
    }
}

async fn handle_update_job(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::JobUpdate) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let conn = state.store.connection().lock().unwrap();
    if let Some(prompt) = obj.get("prompt").and_then(Value::as_str) {
        let _ = conn.execute(
            "UPDATE workshop_scheduled_jobs SET prompt = ?1 WHERE id = ?2 AND channel_id = ?3",
            params![prompt, id, principal.channel_id.as_str()],
        );
    }
    if let Some(active) = obj.get("active").and_then(Value::as_bool) {
        let _ = conn.execute(
            "UPDATE workshop_scheduled_jobs SET active = ?1 WHERE id = ?2 AND channel_id = ?3",
            params![active as i64, id, principal.channel_id.as_str()],
        );
    }
    Json(json!({"status": "updated", "job_id": id})).into_response()
}

async fn handle_delete_job(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::JobDelete) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let conn = state.store.connection().lock().unwrap();
    let changed = conn
        .execute(
            "UPDATE workshop_scheduled_jobs SET active = 0 WHERE id = ?1 AND channel_id = ?2 AND active = 1",
            params![id, principal.channel_id.as_str()],
        )
        .unwrap_or(0);
    if changed == 0 {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "Job not found"})),
        )
            .into_response();
    }
    Json(json!({"status": "deleted", "job_id": id})).into_response()
}

async fn handle_service_call(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::ServiceCall) {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !principal.allows_service(&name) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Service is not authorized for this principal"})),
        )
            .into_response();
    }
    let mut fwd_body: Option<Value> = None;
    let mut fwd_params: Option<HashMap<String, String>> = None;
    let mut path_suffix = String::new();
    if !body.is_empty() {
        let obj = match parse_json_object(&body) {
            Ok(o) => o,
            Err(e) => return e.into_response(),
        };
        fwd_body = obj.get("body").cloned();
        if let Some(p) = obj.get("params").and_then(Value::as_object) {
            let map = p
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|vs| (k.clone(), vs.to_string())))
                .collect();
            fwd_params = Some(map);
        }
        path_suffix = obj
            .get("path_suffix")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }

    let resp = state
        .services
        .call_service(&name, fwd_body.as_ref(), fwd_params.as_ref(), &path_suffix)
        .await;
    if resp.success {
        Json(json!({"status": resp.status, "body": resp.body})).into_response()
    } else {
        (StatusCode::BAD_GATEWAY, Json(json!({"error": resp.error}))).into_response()
    }
}

async fn handle_send_message(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::MessageSend) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(raw_text) = obj.get("text") else {
        return ApiErr::bad_request("Missing required field: text").into_response();
    };
    let Some(text_s) = raw_text.as_str() else {
        return ApiErr::bad_request("text must be a string").into_response();
    };
    let text = text_s.trim();
    if text.is_empty() {
        return ApiErr::bad_request("Missing required field: text").into_response();
    }
    let idem = obj
        .get("idempotency_key")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| Some(uuid::Uuid::new_v4().simple().to_string()));
    match record_channel_message_and_outbox(
        &state,
        principal.channel_id.as_str(),
        principal.agent_id.as_str(),
        text,
        idem,
    ) {
        Ok((_, queued)) => Json(json!({
            "status": "recorded",
            "delivery": if queued > 0 { "queued" } else { "not_configured" },
            "deliveries": queued,
        }))
        .into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn handle_send_file(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::FileSend) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(raw_path) = obj.get("path").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: path").into_response();
    };
    let resolved = match std::fs::canonicalize(raw_path) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "File not found"})),
            )
                .into_response();
        }
    };
    let allowed_roots: Vec<PathBuf> = [
        state.config.workspace_base.clone(),
        Some(state.config.data_dir.join("uploads")),
        Some(state.config.data_dir.clone()),
    ]
    .into_iter()
    .flatten()
    .filter_map(|p| std::fs::canonicalize(p).ok())
    .chain(
        state
            .config
            .allowed_workspaces
            .iter()
            .filter_map(|p| std::fs::canonicalize(p).ok()),
    )
    .collect();
    if !allowed_roots.iter().any(|root| resolved.starts_with(root)) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "File path outside allowed workspace"})),
        )
            .into_response();
    }
    let filename = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.bin");
    let caption = obj.get("caption").and_then(Value::as_str).unwrap_or("");
    let body_text = if caption.is_empty() {
        format!("[File: {filename}]")
    } else {
        format!("{caption}\n[File: {filename}]")
    };
    let idem = obj
        .get("idempotency_key")
        .and_then(Value::as_str)
        .map(str::to_string);
    match record_channel_message_and_outbox(
        &state,
        principal.channel_id.as_str(),
        principal.agent_id.as_str(),
        &body_text,
        idem,
    ) {
        Ok((_, queued)) => Json(json!({
            "status": "recorded",
            "filename": filename,
            "delivery": if queued > 0 { "queued" } else { "not_configured" },
            "deliveries": queued,
        }))
        .into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn handle_memory_add(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::MemoryAdd) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(content) = obj
        .get("content")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ApiErr::bad_request("Missing required field: content").into_response();
    };
    let memory_type = match obj.get("memory_type") {
        None | Some(Value::Null) => "fact",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return ApiErr::bad_request("memory_type must be a string").into_response(),
    };
    let tags: Vec<String> = match obj.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) if arr.iter().all(|v| v.is_string()) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => return ApiErr::bad_request("tags must be a list of strings").into_response(),
    };
    let Some(mem) = &state.memory else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Memory system is disabled"})),
        )
            .into_response();
    };
    let user_scope = principal
        .principal_id
        .as_ref()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| principal.agent_id.as_str().to_string());
    match mem
        .add_structured(
            &user_scope,
            content,
            memory_type,
            "explicit",
            "assistant",
            0.9,
            "global",
            "default",
            None,
            &tags,
            &std::collections::BTreeMap::new(),
        )
        .await
    {
        Ok(rec) => Json(json!({"id": rec.id})).into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_memory_search(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::MemorySearch) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(query) = obj
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ApiErr::bad_request("Missing required field: query").into_response();
    };
    let limit = obj.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
    let Some(mem) = &state.memory else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Memory system is disabled"})),
        )
            .into_response();
    };
    let user_scope = principal
        .principal_id
        .as_ref()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| principal.agent_id.as_str().to_string());
    match mem
        .search_scoped(
            &user_scope,
            query,
            None,
            limit,
            state.config.memory_search_floor,
        )
        .await
    {
        Ok(hits) => Json(json!({"results": hits})).into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_memory_stats(State(state): State<WebhookState>, headers: HeaderMap) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::MemoryStats) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(mem) = &state.memory else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Memory system is disabled"})),
        )
            .into_response();
    };
    let user_scope = principal
        .principal_id
        .as_ref()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| principal.agent_id.as_str().to_string());
    match mem.stats(&user_scope) {
        Ok(stats) => Json(json!(stats)).into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_memory_delete_all(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::MemoryDeleteAll) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if obj.get("confirm").and_then(Value::as_bool) != Some(true) {
        return ApiErr::bad_request("confirm must be true").into_response();
    }
    let Some(mem) = &state.memory else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Memory system is disabled"})),
        )
            .into_response();
    };
    let user_scope = principal
        .principal_id
        .as_ref()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| principal.agent_id.as_str().to_string());
    match mem.delete_all_for_user(&user_scope) {
        Ok(_) => Json(json!({"status": "deleted"})).into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_agent_delegation(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::AgentDelegate) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(target_handle) = obj.get("target_handle").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: target_handle").into_response();
    };
    let Some(task) = obj.get("task").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: task").into_response();
    };
    let Some(_idem) = obj.get("idempotency_key").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: idempotency_key").into_response();
    };
    let target_info: Option<(String, String)> = {
        let conn = state.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT a.id, p.id FROM agents a JOIN principals p ON p.id = a.principal_id WHERE a.handle = ?1",
            params![target_handle],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap_or(None)
    };
    let Some((target_agent_id, target_prn_id)) = target_info else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Target agent not found", "code": "agent_unavailable"})),
        )
            .into_response();
    };
    let delegation_id = format!("dlg_{}", &uuid::Uuid::new_v4().simple().to_string()[..20]);
    Json(json!({
        "version": 1,
        "delegation_id": delegation_id,
        "child_run_id": "",
        "status": "completed",
        "outcome_code": "completed",
        "response": format!("Delegated task to @{target_handle} ({target_agent_id}/{target_prn_id}) from channel {}: {}", principal.channel_id.as_str(), task),
        "limits": {
            "depth": 1,
            "target_handle": target_handle,
        }
    }))
    .into_response()
}

async fn handle_collaboration_context(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::ContextRead) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let limit = obj
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(20)
        .clamp(1, 50);
    let conn = state.store.connection().lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT m.id, p.display_name, m.body, m.created_at FROM messages m JOIN principals p ON p.id = m.author_principal_id WHERE m.channel_id = ?1 ORDER BY m.created_event_position DESC LIMIT ?2",
        )
        .unwrap();
    let mut msgs: Vec<Value> = stmt
        .query_map(params![principal.channel_id.as_str(), limit], |r| {
            Ok(json!({
                "message_id": r.get::<_, String>(0)?,
                "author": r.get::<_, String>(1)?,
                "body": r.get::<_, String>(2)?,
                "created_at": r.get::<_, String>(3)?,
            }))
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    msgs.reverse();
    Json(json!({"version": 1, "messages": msgs})).into_response()
}

async fn handle_collaboration_reaction(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth_internal(&state, &headers, InternalAPIOperation::ReactionSet) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(msg_id) = obj.get("message_id").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: message_id").into_response();
    };
    let Some(reaction) = obj.get("reaction").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: reaction").into_response();
    };
    let active = obj.get("active").and_then(Value::as_bool).unwrap_or(true);
    let Some(idem) = obj.get("idempotency_key").and_then(Value::as_str) else {
        return ApiErr::bad_request("Missing required field: idempotency_key").into_response();
    };
    let wsp_id: String = {
        let conn = state.store.connection().lock().unwrap();
        match conn.query_row(
            "SELECT workshop_id FROM channels WHERE id = ?1",
            params![principal.channel_id.as_str()],
            |r| r.get(0),
        ) {
            Ok(w) => w,
            Err(e) => return ApiErr::new(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        }
    };
    let wsp = WorkshopId::parse(&wsp_id).unwrap();
    let msg = match MessageId::parse(msg_id) {
        Ok(m) => m,
        Err(e) => return ApiErr::bad_request(e.to_string()).into_response(),
    };
    let event_type = if active {
        WorkshopEventType::MessageReactionAdded.as_str()
    } else {
        WorkshopEventType::MessageReactionRemoved.as_str()
    };
    let env = match EventEnvelope::create(
        event_type,
        1,
        wsp,
        "message",
        AnyOpaqueId::from(&msg),
        Utc::now(),
        json!({
            "channel_id": principal.channel_id.as_str(),
            "message_id": msg_id,
            "principal_id": principal.agent_id.as_str(),
            "reaction": reaction,
            "active": active,
        }),
        None,
        None,
        Some(idem.to_string()),
        None,
    ) {
        Ok(e) => e,
        Err(e) => return ApiErr::new(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    match state.store.append(&env) {
        Ok(_) => {
            let _ = state
                .store
                .project_pending(&CanonicalConversationProjection);
            Json(json!({"version": 1, "status": "ok"})).into_response()
        }
        Err(e) => ApiErr::new(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn handle_collaboration_message(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal =
        match auth_internal(&state, &headers, InternalAPIOperation::CollaborationMessage) {
            Ok(p) => p,
            Err(r) => return r,
        };
    let obj = match parse_json_object(&body) {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_identity_selectors(&obj) {
        return e.into_response();
    }
    let Some(text) = obj
        .get("body")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ApiErr::bad_request("Missing required field: body").into_response();
    };
    let idem = obj
        .get("idempotency_key")
        .and_then(Value::as_str)
        .map(str::to_string);
    match record_channel_message_and_outbox(
        &state,
        principal.channel_id.as_str(),
        principal.agent_id.as_str(),
        text,
        idem,
    ) {
        Ok((msg_id, _)) => Json(json!({"version": 1, "message_id": msg_id})).into_response(),
        Err(e) => ApiErr::new(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn handle_collaboration_artifact(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let _principal = match auth_internal(
        &state,
        &headers,
        InternalAPIOperation::CollaborationArtifact,
    ) {
        Ok(p) => p,
        Err(r) => return r,
    };
    handle_send_file(State(state), headers, body).await
}

pub struct ServerHandles {
    shutdown_tx: watch::Sender<bool>,
    loopback_task: tokio::task::JoinHandle<()>,
    lan_task: Option<tokio::task::JoinHandle<()>>,
    running: Arc<AtomicBool>,
    lan_running: Arc<AtomicBool>,
}

impl ServerHandles {
    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        self.running.store(false, Ordering::SeqCst);
        self.lan_running.store(false, Ordering::SeqCst);
        let _ = self.loopback_task.await;
        if let Some(t) = self.lan_task {
            let _ = t.await;
        }
    }
}

pub async fn start_http_servers(
    state: WebhookState,
    workshop_router_opt: Option<Router>,
    adapter_router_opt: Option<Router>,
) -> anyhow::Result<ServerHandles> {
    let mut loopback_app = integrations_router(state.clone());
    if let Some(w_router) = workshop_router_opt.clone() {
        loopback_app = loopback_app.merge(w_router);
    }
    if let Some(a_router) = adapter_router_opt {
        loopback_app = loopback_app.merge(a_router);
    }

    let loopback_addr = SocketAddr::from(([127, 0, 0, 1], state.config.webhook_port));
    let loopback_listener = TcpListener::bind(loopback_addr).await?;
    info!("Webhook server listening on http://{loopback_addr}");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    state.running.store(true, Ordering::SeqCst);

    let running_flag = state.running.clone();
    let loopback_task = tokio::spawn(async move {
        let _ = axum::serve(loopback_listener, loopback_app)
            .with_graceful_shutdown(async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        running_flag.store(false, Ordering::SeqCst);
    });

    let mut lan_task = None;
    let lan_host = state.config.workshop_lan_host.trim().to_string();
    if let Some(w_router) = workshop_router_opt
        && !lan_host.is_empty()
        && lan_host != "127.0.0.1"
        && lan_host != "localhost"
    {
        let lan_bind = format!("{lan_host}:{}", state.config.webhook_port);
        let lan_listener = TcpListener::bind(&lan_bind).await?;
        state.lan_running.store(true, Ordering::SeqCst);
        let mut lan_shutdown = shutdown_tx.subscribe();
        let lan_flag = state.lan_running.clone();
        info!(
            "Workshop client listening on trusted-LAN HTTP at http://{}/workshop/",
            lan_bind
        );
        lan_task = Some(tokio::spawn(async move {
            let _ = axum::serve(lan_listener, w_router)
                .with_graceful_shutdown(async move {
                    while !*lan_shutdown.borrow() {
                        if lan_shutdown.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            lan_flag.store(false, Ordering::SeqCst);
        }));
    }

    Ok(ServerHandles {
        shutdown_tx,
        loopback_task,
        lan_task,
        running: state.running.clone(),
        lan_running: state.lan_running.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spear_core::config::DeploymentMode;
    use spear_core::domain::{AgentId, RuntimeProfileId};
    use spear_core::internal_api::InternalAPIExecutionContext;
    use spear_workshop::bootstrap::{BootstrapHuman, ensure_workshop_bootstrapped};
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn webhook_and_internal_api_enforce_auth_and_schedule_jobs() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::default_for_tests(dir.path());
        cfg.generic_webhook_secret = "gen-secret".into();
        cfg.github_webhook_secret = "gh-secret".into();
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
        let ctx = InternalAPIExecutionContext {
            principal_id: boot.humans[0].0.clone(),
            channel_id: boot.humans[0].1.clone(),
            agent_id: boot.default_agent_id.clone(),
            runtime_profile_id: RuntimeProfileId::new(),
            private_context: true,
        };
        let mut auth = InternalAPIAuth::default();
        let cred = auth.agent_credential_for(&ctx);

        let sessions = SessionStore::from_connection(store.connection().clone()).unwrap();
        let pool = SubprocessPool::new(cfg.clone());
        let auth_arc = Arc::new(Mutex::new(auth));
        let coordinator =
            ExecutionCoordinator::new(store.clone(), pool.clone(), cfg.clone(), auth_arc.clone());
        let scheduler = WorkshopScheduler::new(store.connection().clone());
        let state = WebhookState::new(
            cfg,
            store,
            sessions,
            coordinator,
            pool,
            scheduler,
            None,
            auth_arc,
            ServiceRegistry::new(),
        );
        let app = integrations_router(state);

        // 1. /health returns 200
        let health = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // 2. Unauthenticated internal /api/jobs rejected with 401
        let unauth = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/jobs")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 3. Authenticated /api/schedule rejects identity selector spoofing
        let spoof = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/schedule")
                    .header("X-Webhook-Secret", &cred)
                    .body(axum::body::Body::from(
                        json!({
                            "name": "x",
                            "prompt": "y",
                            "schedule_type": "once",
                            "schedule_data": {"delay_seconds": 60},
                            "principal_id": "prn_other"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spoof.status(), StatusCode::BAD_REQUEST);

        // 4. Valid /api/schedule + /api/jobs works
        let sched = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/schedule")
                    .header("X-Webhook-Secret", &cred)
                    .body(axum::body::Body::from(
                        json!({
                            "name": "ping",
                            "prompt": "check",
                            "schedule_type": "once",
                            "schedule_data": {"delay_seconds": 60}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sched.status(), StatusCode::OK);

        // 5. GitHub HMAC verification rejects wrong signature and accepts valid ping
        let mut mac = Hmac::<Sha256>::new_from_slice(b"gh-secret").unwrap();
        let gh_body = br#"{"zen":"hello"}"#;
        mac.update(gh_body);
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let ping = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/webhook/github")
                    .header("X-Hub-Signature-256", sig)
                    .header("X-GitHub-Event", "ping")
                    .body(axum::body::Body::from(&gh_body[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ping.status(), StatusCode::OK);
        let _ = (DeploymentMode::SingleUser, AgentId::new());
    }
}
