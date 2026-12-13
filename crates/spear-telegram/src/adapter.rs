//! Telegram adapter lifecycle, webhook `/webhook/telegram` ingress, polling loop, and turn runner.

use crate::commands::{
    ActiveTelegramRun, TelegramBotContext, dispatch_callback, dispatch_command, parse_command,
    telegram_bot_commands,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use spear_backends::pool::BackendSelection;
use spear_core::domain::{
    AgentId, AnyOpaqueId, ChannelId, EventEnvelope, MessageId, OpaqueId, PrincipalId,
    RuntimeProfileId, WorkshopEventType, WorkshopId,
};
use spear_integrations::transcribe::transcribe_voice;
use spear_store::event_store::WorkshopEventStore;
use spear_store::projection::CanonicalConversationProjection;
use spear_workshop::bootstrap::{BootstrapHuman, ensure_workshop_bootstrapped};
use spear_workshop::execution::default_workspace_for_config;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelegramAdapterState {
    New,
    Starting,
    Ready,
    Draining,
    Stopped,
    Failed,
}

impl TelegramAdapterState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Draining => "draining",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

pub fn is_stop_update(data: &Value) -> bool {
    let Some(text) = data.pointer("/message/text").and_then(Value::as_str) else {
        return false;
    };
    matches!(parse_command(text), Some((ref cmd, _)) if cmd == "stop")
}

#[derive(Clone)]
pub struct TelegramWebhookState {
    pub ctx: TelegramBotContext,
    pub webhook_secret: String,
    pub active_worker: Arc<AtomicBool>,
}

pub fn telegram_webhook_router(state: TelegramWebhookState) -> Router {
    Router::new()
        .route("/webhook/telegram", post(handle_telegram_webhook))
        .with_state(state)
}

async fn handle_telegram_webhook(
    State(state): State<TelegramWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let provided = headers
        .get("X-Telegram-Bot-Api-Secret-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = &state.webhook_secret;
    let valid = !expected.is_empty()
        && expected.len() == provided.len()
        && bool::from(expected.as_bytes().ct_eq(provided.as_bytes()));
    if !valid {
        return (StatusCode::FORBIDDEN, "Invalid secret token").into_response();
    }

    let Ok(payload_str) = std::str::from_utf8(&body) else {
        return (StatusCode::BAD_REQUEST, "Invalid UTF-8").into_response();
    };
    let Ok(update) = serde_json::from_str::<Value>(payload_str) else {
        return (StatusCode::BAD_REQUEST, "Invalid JSON").into_response();
    };
    let update_id = update.get("update_id").and_then(Value::as_i64).unwrap_or(0);
    if update_id <= 0 {
        return (StatusCode::BAD_REQUEST, "Missing update_id").into_response();
    }

    if is_stop_update(&update) {
        let ctx = state.ctx.clone();
        let upd = update.clone();
        tokio::spawn(async move {
            process_telegram_update(&ctx, &upd).await;
        });
        return StatusCode::OK.into_response();
    }

    if let Err(e) = state
        .ctx
        .sessions
        .enqueue_telegram_update(update_id, payload_str)
    {
        error!("Failed queueing Telegram update {update_id}: {e}");
        return (StatusCode::INTERNAL_SERVER_ERROR, "Queue error").into_response();
    }
    StatusCode::OK.into_response()
}

pub async fn process_telegram_update(ctx: &TelegramBotContext, update: &Value) {
    if let Some(cb) = update.get("callback_query") {
        let cb_id = cb.get("id").and_then(Value::as_str).unwrap_or("");
        let user_id = cb.pointer("/from/id").and_then(Value::as_i64).unwrap_or(0);
        let chat_id = cb
            .pointer("/message/chat/id")
            .and_then(Value::as_i64)
            .unwrap_or(user_id);
        let data = cb.get("data").and_then(Value::as_str).unwrap_or("");
        let reply = dispatch_callback(ctx, chat_id, user_id, data).await;
        let _ = ctx.client.answer_callback_query(cb_id, Some(&reply)).await;
        let _ = ctx.client.send_message(chat_id, &reply, None).await;
        return;
    }

    let Some(msg) = update.get("message") else {
        return;
    };
    let chat_id = msg.pointer("/chat/id").and_then(Value::as_i64).unwrap_or(0);
    let user_id = msg.pointer("/from/id").and_then(Value::as_i64).unwrap_or(0);
    if chat_id == 0 || user_id == 0 {
        return;
    }
    if !ctx.is_authorized_user(user_id) {
        let _ = ctx
            .client
            .send_message(chat_id, "You are not authorized to use this bot.", None)
            .await;
        return;
    }

    if let Some(text) = msg.get("text").and_then(Value::as_str) {
        if let Some((cmd, args)) = parse_command(text) {
            let (reply, markup) = dispatch_command(ctx, chat_id, user_id, &cmd, &args).await;
            let _ = ctx.client.send_message(chat_id, &reply, markup).await;
            return;
        }
        if let Some(totp_res) = ctx.try_consume_totp_reply(user_id, text) {
            match totp_res {
                Ok(pending_cmd) => {
                    if let Some((cmd, args)) = parse_command(&pending_cmd) {
                        let (reply, markup) =
                            dispatch_command(ctx, chat_id, user_id, &cmd, &args).await;
                        let _ = ctx.client.send_message(chat_id, &reply, markup).await;
                    }
                }
                Err(err) => {
                    let _ = ctx.client.send_message(chat_id, &err, None).await;
                }
            }
            return;
        }
        run_prompt_turn(ctx, chat_id, user_id, text).await;
        return;
    }

    if let Some(file_id) = msg.pointer("/voice/file_id").and_then(Value::as_str) {
        if !ctx.config.voice_enabled {
            let _ = ctx
                .client
                .send_message(
                    chat_id,
                    "Voice transcription is disabled (VOICE_ENABLED=false).",
                    None,
                )
                .await;
            return;
        }
        match ctx.client.download_file(file_id).await {
            Ok((_, audio_bytes)) => {
                match transcribe_voice(&audio_bytes, &ctx.config.whisper_model_path).await {
                    Ok(transcript) if !transcript.trim().is_empty() => {
                        let _ = ctx
                            .client
                            .send_message(chat_id, &format!("Transcript: {transcript}"), None)
                            .await;
                        run_prompt_turn(ctx, chat_id, user_id, &transcript).await;
                    }
                    Ok(_) => {
                        let _ = ctx
                            .client
                            .send_message(chat_id, "Could not transcribe empty audio.", None)
                            .await;
                    }
                    Err(e) => {
                        let _ = ctx
                            .client
                            .send_message(
                                chat_id,
                                &format!("Voice transcription failed: {e}"),
                                None,
                            )
                            .await;
                    }
                }
            }
            Err(e) => {
                let _ = ctx
                    .client
                    .send_message(
                        chat_id,
                        &format!("Failed downloading voice message: {e}"),
                        None,
                    )
                    .await;
            }
        }
        return;
    }

    // Handle documents/photos by staging inside data_dir/uploads
    let doc_id = msg
        .pointer("/document/file_id")
        .and_then(Value::as_str)
        .or_else(|| {
            msg.get("photo")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|p| p.get("file_id"))
                .and_then(Value::as_str)
        });
    if let Some(fid) = doc_id {
        let caption = msg.get("caption").and_then(Value::as_str).unwrap_or("");
        if let Ok((rel_path, bytes)) = ctx.client.download_file(fid).await {
            let upload_dir = ctx
                .config
                .data_dir
                .join("uploads")
                .join(chat_id.to_string());
            let _ = std::fs::create_dir_all(&upload_dir);
            let fname = PathBuf::from(&rel_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "upload.bin".into());
            let target = upload_dir.join(&fname);
            let _ = std::fs::write(&target, &bytes);
            let prompt = format!(
                "User uploaded file saved at {}.{}",
                target.display(),
                if caption.is_empty() {
                    String::new()
                } else {
                    format!("\n\nCaption: {caption}")
                }
            );
            run_prompt_turn(ctx, chat_id, user_id, &prompt).await;
        }
    }
}

async fn run_prompt_turn(ctx: &TelegramBotContext, chat_id: i64, user_id: i64, prompt: &str) {
    let _ = ctx.client.send_chat_action(chat_id, "typing").await;

    let (wsp, chn, prn, agt) = match resolve_or_bootstrap_telegram_channel(ctx, chat_id, user_id) {
        Ok(ids) => ids,
        Err(e) => {
            let _ = ctx
                .client
                .send_message(chat_id, &format!("Workshop binding error: {e}"), None)
                .await;
            return;
        }
    };

    let msg_id = MessageId::new();
    let Ok(msg_env) = EventEnvelope::create(
        WorkshopEventType::MessageCreated.as_str(),
        1,
        wsp.clone(),
        "message",
        AnyOpaqueId::from(&msg_id),
        Utc::now(),
        json!({
            "channel_id": chn.as_str(),
            "author_principal_id": prn.as_str(),
            "body": prompt,
        }),
        None,
        Some(prn.clone()),
        Some(format!("tg_in_{}", uuid::Uuid::new_v4().simple())),
        None,
    ) else {
        return;
    };
    if let Err(e) = ctx.store.append(&msg_env) {
        let _ = ctx
            .client
            .send_message(chat_id, &format!("Event store error: {e}"), None)
            .await;
        return;
    }
    let _ = ctx.store.project_pending(&CanonicalConversationProjection);

    let run_id = match ctx.coordinator.accept_run(
        &wsp,
        &chn,
        &prn,
        &agt,
        &msg_id,
        &format!("tg_run_{}", uuid::Uuid::new_v4().simple()),
        None,
        None,
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = ctx
                .client
                .send_message(chat_id, &format!("Run acceptance failed: {e}"), None)
                .await;
            return;
        }
    };

    ctx.active_runs.lock().unwrap().insert(
        chat_id,
        ActiveTelegramRun {
            workshop_id: wsp.clone(),
            channel_id: chn.clone(),
            principal_id: prn.clone(),
            run_id: run_id.clone(),
        },
    );

    let backend = ctx
        .sessions
        .get_setting(&format!("backend:{chat_id}"))
        .ok()
        .flatten()
        .unwrap_or_else(|| ctx.config.default_backend.clone());
    let model = ctx
        .sessions
        .get_setting(&format!("model:{chat_id}"))
        .ok()
        .flatten()
        .unwrap_or_else(|| ctx.config.default_model.clone());
    let ws = ctx
        .sessions
        .get_setting(&format!("workspace:{chat_id}"))
        .ok()
        .flatten()
        .map(PathBuf::from)
        .unwrap_or_else(|| default_workspace_for_config(&ctx.config));
    let user_cfg = ctx.config.get_user_config(chat_id);
    let rtp = user_cfg
        .and_then(|u| u.runtime_profile_id.as_deref())
        .and_then(|s| RuntimeProfileId::parse(s).ok())
        .unwrap_or_default();
    let os_user = user_cfg.and_then(|u| u.os_user.clone());

    let selection = BackendSelection {
        backend,
        provider: ctx.config.default_provider.clone(),
        model,
        workspace: ws,
        timeout_seconds: ctx.config.default_timeout,
        workspace_config: None,
        retained_context_revision: None,
    };

    let result = ctx
        .coordinator
        .execute_run(
            wsp,
            chn,
            prn,
            agt,
            run_id.clone(),
            rtp,
            selection,
            prompt.to_string(),
            os_user,
            true,
        )
        .await;
    ctx.active_runs.lock().unwrap().remove(&chat_id);

    match result {
        Ok(reply) if !reply.trim().is_empty() => {
            let _ = ctx.client.send_message(chat_id, &reply, None).await;
        }
        Ok(_) => {
            let _ = ctx
                .client
                .send_message(chat_id, "(No output generated.)", None)
                .await;
        }
        Err(e) => {
            let _ = ctx
                .client
                .send_message(chat_id, &format!("Run failed: {e}"), None)
                .await;
        }
    }
}

fn resolve_or_bootstrap_telegram_channel(
    ctx: &TelegramBotContext,
    chat_id: i64,
    user_id: i64,
) -> Result<(WorkshopId, ChannelId, PrincipalId, AgentId), String> {
    let ext_id = chat_id.to_string();
    let existing: Option<(String, String)> = {
        let conn = ctx.store.connection().lock().unwrap();
        conn.query_row(
            "SELECT c.id, c.workshop_id FROM channel_bindings cb JOIN channels c ON c.id = cb.channel_id WHERE cb.transport = 'telegram' AND cb.external_channel_id = ?1 LIMIT 1",
            params![ext_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
    };

    if let Some((chn_s, wsp_s)) = existing {
        let conn = ctx.store.connection().lock().unwrap();
        let agt_s: String = conn
            .query_row("SELECT id FROM agents LIMIT 1", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let prn_s: String = conn
            .query_row(
                "SELECT principal_id FROM external_identities WHERE transport = 'telegram' AND external_subject = ?1 LIMIT 1",
                params![user_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| {
                conn.query_row(
                    "SELECT id FROM principals WHERE kind = 'human' LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or_default()
            });
        return Ok((
            WorkshopId::parse(&wsp_s).map_err(|e| e.to_string())?,
            ChannelId::parse(&chn_s).map_err(|e| e.to_string())?,
            PrincipalId::parse(&prn_s).map_err(|e| e.to_string())?,
            AgentId::parse(&agt_s).map_err(|e| e.to_string())?,
        ));
    }

    let boot = ensure_workshop_bootstrapped(
        &ctx.store,
        "Spear",
        &[BootstrapHuman {
            display_name: format!("Telegram {user_id}"),
            role: "admin".into(),
            transport: "telegram".into(),
            external_subject: user_id.to_string(),
            external_channel_id: ext_id,
            runtime_profile_id: None,
            handle: Some(format!("tg_{user_id}")),
        }],
        None,
    )
    .map_err(|e| e.to_string())?;
    let (prn, chn) = boot
        .humans
        .first()
        .cloned()
        .ok_or_else(|| "bootstrap returned no human".to_string())?;
    Ok((boot.workshop_id, chn, prn, boot.default_agent_id))
}

pub async fn run_polling_loop(ctx: TelegramBotContext, mut shutdown: watch::Receiver<bool>) {
    let _ = ctx.client.set_my_commands(&telegram_bot_commands()).await;
    let mut offset: Option<i64> = None;
    info!("Telegram long-polling loop started");
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            res = ctx.client.get_updates(offset, 25) => {
                match res {
                    Ok(updates) => {
                        for upd in updates {
                            if let Some(uid) = upd.get("update_id").and_then(Value::as_i64) {
                                offset = Some(uid + 1);
                            }
                            let c = ctx.clone();
                            tokio::spawn(async move {
                                process_telegram_update(&c, &upd).await;
                            });
                        }
                    }
                    Err(e) => {
                        warn!("Telegram getUpdates error: {e}");
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

pub async fn run_webhook_queue_worker(
    ctx: TelegramBotContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = ctx.sessions.requeue_processing_telegram_updates();
    if let (Some(url), Some(sec)) = (
        ctx.config.telegram_webhook_url.as_deref(),
        ctx.config.telegram_webhook_secret.as_deref(),
    ) {
        if let Err(e) = ctx
            .client
            .set_webhook(url, sec, &["message", "callback_query"])
            .await
        {
            warn!("Failed registering Telegram webhook on startup: {e}");
        } else {
            info!("Registered Telegram webhook: {url}");
        }
    }
    let _ = ctx.client.set_my_commands(&telegram_bot_commands()).await;

    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Ok(Some(item)) = ctx.sessions.claim_next_telegram_update() {
            if let Ok(val) = serde_json::from_str::<Value>(&item.payload) {
                process_telegram_update(&ctx, &val).await;
                let _ = ctx.sessions.complete_telegram_update(item.id);
            } else {
                let _ = ctx
                    .sessions
                    .fail_telegram_update(item.id, "invalid json payload", false);
            }
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

pub fn ensure_clean_shutdown_helper(store: &WorkshopEventStore) {
    let _ = store;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::TelegramClient;
    use spear_backends::pool::SubprocessPool;
    use spear_core::config::Config;
    use spear_core::internal_api::InternalAPIAuth;
    use spear_store::sessions::SessionStore;
    use spear_workshop::execution::ExecutionCoordinator;
    use spear_workshop::scheduler::WorkshopScheduler;
    use std::sync::Mutex;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn webhook_rejects_bad_secret_and_enqueues_valid_update() {
        assert!(is_stop_update(&json!({"message": {"text": "/stop"}})));
        assert!(!is_stop_update(&json!({"message": {"text": "hello"}})));

        let dir = tempdir().unwrap();
        let cfg = Config::default_for_tests(dir.path());
        let store = WorkshopEventStore::open(&cfg.session_db_path).unwrap();
        let sessions = SessionStore::from_connection(store.connection().clone()).unwrap();
        let pool = SubprocessPool::new(cfg.clone());
        let auth = Arc::new(Mutex::new(InternalAPIAuth::default()));
        let coord = ExecutionCoordinator::new(store.clone(), pool.clone(), cfg.clone(), auth);
        let sched = WorkshopScheduler::new(store.connection().clone());
        let ctx = TelegramBotContext::new(
            cfg,
            TelegramClient::new("123:test"),
            store,
            sessions.clone(),
            coord,
            pool,
            sched,
            None,
            None,
        );
        let state = TelegramWebhookState {
            ctx,
            webhook_secret: "secret-tok".into(),
            active_worker: Arc::new(AtomicBool::new(false)),
        };
        let app = telegram_webhook_router(state);

        let bad = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/webhook/telegram")
                    .header("X-Telegram-Bot-Api-Secret-Token", "wrong")
                    .body(axum::body::Body::from(r#"{"update_id":1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);

        let ok = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/webhook/telegram")
                    .header("X-Telegram-Bot-Api-Secret-Token", "secret-tok")
                    .body(axum::body::Body::from(
                        r#"{"update_id":42,"message":{"message_id":1,"chat":{"id":10},"from":{"id":10},"text":"hi"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let claimed = sessions.claim_next_telegram_update().unwrap().unwrap();
        assert_eq!(claimed.update_id, 42);
    }
}
