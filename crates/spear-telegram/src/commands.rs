//! All 24 Telegram slash commands, inline keyboards, TOTP verification, and callbacks.

use crate::client::{BotCommandDef, TelegramClient};
use chrono::Utc;
use rusqlite::params;
use serde_json::{Value, json};
use spear_backends::model_discovery::curated_models;
use spear_backends::pool::SubprocessPool;
use spear_core::backend_registry::SUPPORTED_BACKENDS;
use spear_core::config::{Config, is_workspace_allowed};
use spear_core::domain::{ChannelId, PrincipalId, RunId, WorkshopId};
use spear_core::totp::{is_totp_configured, verify_code_for_principal};
use spear_integrations::github_api::register_webhook;
use spear_integrations::tts::{DEFAULT_VOICE, VOICES};
use spear_integrations::webhook::WebhookState;
use spear_memory::vector_store::MemoryStore;
use spear_store::event_store::WorkshopEventStore;
use spear_store::sessions::SessionStore;
use spear_workshop::execution::{ExecutionCoordinator, default_workspace_for_config};
use spear_workshop::scheduler::WorkshopScheduler;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct ActiveTelegramRun {
    pub workshop_id: WorkshopId,
    pub channel_id: ChannelId,
    pub principal_id: PrincipalId,
    pub run_id: RunId,
}

#[derive(Clone)]
pub struct TelegramBotContext {
    pub config: Config,
    pub client: TelegramClient,
    pub store: WorkshopEventStore,
    pub sessions: SessionStore,
    pub coordinator: ExecutionCoordinator,
    pub pool: SubprocessPool,
    pub scheduler: WorkshopScheduler,
    pub memory: Option<MemoryStore>,
    pub webhook_state: Option<WebhookState>,
    pub totp_sessions: Arc<Mutex<HashMap<i64, Instant>>>,
    pub pending_totp_challenges: Arc<Mutex<HashMap<i64, (String, Instant)>>>,
    pub active_runs: Arc<Mutex<HashMap<i64, ActiveTelegramRun>>>,
}

impl TelegramBotContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        client: TelegramClient,
        store: WorkshopEventStore,
        sessions: SessionStore,
        coordinator: ExecutionCoordinator,
        pool: SubprocessPool,
        scheduler: WorkshopScheduler,
        memory: Option<MemoryStore>,
        webhook_state: Option<WebhookState>,
    ) -> Self {
        Self {
            config,
            client,
            store,
            sessions,
            coordinator,
            pool,
            scheduler,
            memory,
            webhook_state,
            totp_sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_totp_challenges: Arc::new(Mutex::new(HashMap::new())),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_authorized_user(&self, user_id: i64) -> bool {
        self.config.allowed_user_ids.is_empty() || self.config.allowed_user_ids.contains(&user_id)
    }

    pub fn has_valid_totp_session(&self, user_id: i64) -> bool {
        if !matches!(is_totp_configured(), Ok(true)) {
            return true;
        }
        let guard = self.totp_sessions.lock().unwrap();
        let Some(exp) = guard.get(&user_id) else {
            return false;
        };
        Instant::now() < *exp
    }

    pub fn grant_totp_session(&self, user_id: i64) {
        let mins = self.config.totp_session_minutes.max(1);
        self.totp_sessions
            .lock()
            .unwrap()
            .insert(user_id, Instant::now() + Duration::from_secs(mins * 60));
    }

    pub fn try_consume_totp_reply(
        &self,
        user_id: i64,
        code: &str,
    ) -> Option<Result<String, String>> {
        let now = Instant::now();
        let pending = {
            let mut guard = self.pending_totp_challenges.lock().unwrap();
            let (cmd, exp) = guard.get(&user_id).cloned()?;
            if now >= exp {
                guard.remove(&user_id);
                return None;
            }
            guard.remove(&user_id);
            cmd
        };
        match verify_code_for_principal(
            code.trim(),
            user_id,
            self.config.totp_lockout_attempts,
            self.config.totp_lockout_minutes,
        ) {
            Ok((true, _)) => {
                self.grant_totp_session(user_id);
                Some(Ok(pending))
            }
            Ok((false, msg)) => Some(Err(msg.unwrap_or_else(|| "Invalid 2FA code.".into()))),
            Err(e) => Some(Err(e.to_string())),
        }
    }
}

pub fn telegram_bot_commands() -> Vec<BotCommandDef> {
    vec![
        BotCommandDef {
            command: "stop".into(),
            description: "Interrupt current response".into(),
        },
        BotCommandDef {
            command: "new".into(),
            description: "Start a fresh session".into(),
        },
        BotCommandDef {
            command: "models".into(),
            description: "Choose a model".into(),
        },
        BotCommandDef {
            command: "model".into(),
            description: "Switch model directly".into(),
        },
        BotCommandDef {
            command: "backends".into(),
            description: "Choose a backend".into(),
        },
        BotCommandDef {
            command: "backend".into(),
            description: "Show or switch backend".into(),
        },
        BotCommandDef {
            command: "settings".into(),
            description: "Show or change your settings".into(),
        },
        BotCommandDef {
            command: "memory".into(),
            description: "Browse, search, and manage remembered facts".into(),
        },
        BotCommandDef {
            command: "workspace".into(),
            description: "Switch working directory".into(),
        },
        BotCommandDef {
            command: "workspaces".into(),
            description: "List recent workspaces".into(),
        },
        BotCommandDef {
            command: "github".into(),
            description: "Show GitHub settings".into(),
        },
        BotCommandDef {
            command: "notifications".into(),
            description: "Route personal notifications".into(),
        },
        BotCommandDef {
            command: "preferences".into(),
            description: "View or edit your preferences".into(),
        },
        BotCommandDef {
            command: "voice".into(),
            description: "Toggle voice or set voice name".into(),
        },
        BotCommandDef {
            command: "voices".into(),
            description: "Choose a voice".into(),
        },
        BotCommandDef {
            command: "stats".into(),
            description: "Show canonical runtime status".into(),
        },
        BotCommandDef {
            command: "job".into(),
            description: "Manage scheduled jobs".into(),
        },
        BotCommandDef {
            command: "webhooks".into(),
            description: "Show webhook server status".into(),
        },
        BotCommandDef {
            command: "help".into(),
            description: "Show available commands".into(),
        },
    ]
}

pub const ALL_RECOGNIZED_COMMANDS: &[&str] = &[
    "start",
    "new",
    "models",
    "model",
    "backends",
    "backend",
    "stats",
    "help",
    "job",
    "jobs",
    "settings",
    "project",
    "workspace",
    "ws",
    "workspaces",
    "voice",
    "voices",
    "webhooks",
    "github",
    "notifications",
    "preferences",
    "review",
    "memory",
    "stop",
];

pub fn parse_command(text: &str) -> Option<(String, String)> {
    let trimmed = text.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut parts = trimmed[1..].splitn(2, char::is_whitespace);
    let raw_cmd = parts.next()?;
    let cmd = raw_cmd.split('@').next()?.to_ascii_lowercase();
    let args = parts.next().unwrap_or("").trim().to_string();
    Some((cmd, args))
}

pub fn help_text() -> String {
    [
        "Spear — Personal Agent Bridge",
        "",
        "Session & Runtime:",
        "  /new — Start a fresh conversation",
        "  /stop — Interrupt the active run",
        "  /stats — Show runtime status & backend/model",
        "  /models / /model <name> — Switch model",
        "  /backends / /backend <name> — Switch backend",
        "  /workspace <path> (/ws) | /workspaces — Switch workspace",
        "",
        "Memory, Scheduling & Integrations:",
        "  /memory [stats|search <q>|forget <q>|clear] — Manage memory",
        "  /job [list|cancel <id>] — Manage scheduled jobs",
        "  /voice [on|off|<name>] | /voices — Voice output settings",
        "  /github [status|add owner/repo] — GitHub settings",
        "  /notifications | /preferences | /webhooks | /review <pr>",
    ]
    .join("\n")
}

pub async fn dispatch_command(
    ctx: &TelegramBotContext,
    chat_id: i64,
    user_id: i64,
    cmd: &str,
    args: &str,
) -> (String, Option<Value>) {
    if !ctx.is_authorized_user(user_id) {
        return ("You are not authorized to use this bot.".into(), None);
    }

    if !ALL_RECOGNIZED_COMMANDS.contains(&cmd) {
        return (
            format!("Unknown command: /{cmd}\nTry /help for available commands."),
            None,
        );
    }

    if !matches!(cmd, "start" | "help") && !ctx.has_valid_totp_session(user_id) {
        let secs = ctx.config.totp_challenge_seconds.max(30);
        ctx.pending_totp_challenges.lock().unwrap().insert(
            user_id,
            (
                format!("/{cmd} {args}").trim().to_string(),
                Instant::now() + Duration::from_secs(secs),
            ),
        );
        return (
            "Two-factor authentication required. Reply with your 6-digit authenticator code."
                .into(),
            None,
        );
    }

    match cmd {
        "start" | "help" => (help_text(), None),
        "stop" => {
            let active = ctx.active_runs.lock().unwrap().remove(&chat_id);
            if let Some(run) = active {
                let _ = ctx
                    .coordinator
                    .cancel_run(
                        &run.workshop_id,
                        &run.channel_id,
                        &run.principal_id,
                        &run.run_id,
                    )
                    .await;
                (format!("Stopped active run {}.", run.run_id), None)
            } else {
                ("No active run in this chat.".into(), None)
            }
        }
        "new" => {
            let _ = ctx.sessions.clear_session(chat_id);
            (
                "Started a fresh session for your next message.".into(),
                None,
            )
        }
        "backend" => {
            let arg = args.trim().to_ascii_lowercase();
            let key = format!("backend:{chat_id}");
            if arg.is_empty() {
                let current = ctx
                    .sessions
                    .get_setting(&key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| ctx.config.default_backend.clone());
                (
                    format!(
                        "Active backend: {current}\nAvailable: {}",
                        SUPPORTED_BACKENDS.join(", ")
                    ),
                    None,
                )
            } else if SUPPORTED_BACKENDS.contains(&arg.as_str()) {
                let _ = ctx.sessions.set_setting(&key, &arg);
                (format!("Switched backend to {arg}."), None)
            } else {
                (
                    format!(
                        "Unknown backend '{arg}'. Known: {}",
                        SUPPORTED_BACKENDS.join(", ")
                    ),
                    None,
                )
            }
        }
        "backends" => {
            let buttons: Vec<Vec<Value>> = SUPPORTED_BACKENDS
                .iter()
                .map(|b| vec![json!({ "text": b, "callback_data": format!("backend:{b}") })])
                .collect();
            (
                "Choose a backend:".into(),
                Some(json!({ "inline_keyboard": buttons })),
            )
        }
        "model" => {
            let arg = args.trim();
            let key = format!("model:{chat_id}");
            if arg.is_empty() {
                let current = ctx
                    .sessions
                    .get_setting(&key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| ctx.config.default_model.clone());
                (format!("Active model: {current}"), None)
            } else {
                let _ = ctx.sessions.set_setting(&key, arg);
                (format!("Switched model to {arg}."), None)
            }
        }
        "models" => {
            let backend = ctx
                .sessions
                .get_setting(&format!("backend:{chat_id}"))
                .ok()
                .flatten()
                .unwrap_or_else(|| ctx.config.default_backend.clone());
            let models = curated_models(&backend, &ctx.config.default_provider);
            let mut buttons: Vec<Vec<Value>> = models
                .into_iter()
                .map(|m| vec![json!({ "text": m.model_id, "callback_data": format!("model:{}", m.model_id) })])
                .collect();
            buttons.push(vec![
                json!({ "text": "Refresh", "callback_data": "models:refresh" }),
            ]);
            (
                format!("Models for {backend}:"),
                Some(json!({ "inline_keyboard": buttons })),
            )
        }
        "workspace" | "ws" => {
            let arg = args.trim();
            let key = format!("workspace:{chat_id}");
            if arg.is_empty() {
                let cur = ctx
                    .sessions
                    .get_setting(&key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| {
                        default_workspace_for_config(&ctx.config)
                            .display()
                            .to_string()
                    });
                (format!("Current workspace: {cur}"), None)
            } else {
                let path = PathBuf::from(arg);
                let ucfg = ctx.config.get_user_config(chat_id);
                let base = ucfg
                    .and_then(|u| u.workspace_base.as_deref())
                    .or(ctx.config.workspace_base.as_deref());
                let allowed = ucfg
                    .map(|u| u.allowed_workspaces.as_slice())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(ctx.config.allowed_workspaces.as_slice());
                if !is_workspace_allowed(&path, base, allowed) {
                    return ("Workspace is not in the allowed roots.".into(), None);
                }
                let s = path.display().to_string();
                let _ = ctx.sessions.set_setting(&key, &s);
                let _ = ctx.sessions.record_workspace_history(chat_id, &s);
                (format!("Switched workspace to {s}."), None)
            }
        }
        "workspaces" => {
            let hist = ctx
                .sessions
                .list_workspace_history(chat_id)
                .unwrap_or_default();
            if hist.is_empty() {
                ("No recent workspaces recorded.".into(), None)
            } else {
                let buttons: Vec<Vec<Value>> = hist
                    .iter()
                    .take(8)
                    .map(|p| vec![json!({ "text": p, "callback_data": format!("ws:{p}") })])
                    .collect();
                (
                    format!("Recent workspaces:\n{}", hist.join("\n")),
                    Some(json!({ "inline_keyboard": buttons })),
                )
            }
        }
        "voice" => {
            let arg = args.trim().to_ascii_lowercase();
            let mode_key = format!("voice_mode:{chat_id}");
            let name_key = format!("voice_name:{chat_id}");
            if arg.is_empty() {
                let mode = ctx
                    .sessions
                    .get_setting(&mode_key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "off".into());
                let name = ctx
                    .sessions
                    .get_setting(&name_key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| DEFAULT_VOICE.into());
                (format!("Voice output: {mode} (voice: {name})"), None)
            } else if matches!(arg.as_str(), "on" | "off") {
                let _ = ctx.sessions.set_setting(&mode_key, &arg);
                (format!("Voice output set to {arg}."), None)
            } else if VOICES.iter().any(|(k, _)| *k == arg) {
                let _ = ctx.sessions.set_setting(&name_key, &arg);
                let _ = ctx.sessions.set_setting(&mode_key, "on");
                (format!("Voice set to {arg} (enabled)."), None)
            } else {
                (
                    format!(
                        "Unknown option '{arg}'. Use on/off or a voice name ({})",
                        VOICES
                            .iter()
                            .map(|(k, _)| *k)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    None,
                )
            }
        }
        "voices" => {
            let buttons: Vec<Vec<Value>> = VOICES
                .iter()
                .map(|(k, label)| {
                    vec![json!({ "text": *label, "callback_data": format!("voice:{k}") })]
                })
                .collect();
            (
                "Choose a voice:".into(),
                Some(json!({ "inline_keyboard": buttons })),
            )
        }
        "stats" => {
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
                .unwrap_or_else(|| {
                    default_workspace_for_config(&ctx.config)
                        .display()
                        .to_string()
                });
            (
                format!(
                    "Spear Status\nBackend: {backend}\nModel: {model}\nWorkspace: {ws}\nMemory enabled: {}\nVoice transcription: {}",
                    ctx.config.memory_enabled, ctx.config.voice_enabled
                ),
                None,
            )
        }
        "settings" | "preferences" | "project" => (
            format!(
                "Default backend: {}\nDefault model: {}\nDefault timeout: {}s\nDeployment mode: {:?}",
                ctx.config.default_backend,
                ctx.config.default_model,
                ctx.config.default_timeout,
                ctx.config.deployment_mode
            ),
            None,
        ),
        "job" | "jobs" => {
            let sub = args.split_whitespace().collect::<Vec<_>>();
            if sub.first().copied() == Some("cancel") {
                if let Some(id_s) = sub.get(1)
                    && let Ok(id) = id_s.parse::<i64>()
                {
                    let conn = ctx.store.connection().lock().unwrap();
                    let n = conn
                        .execute(
                            "UPDATE workshop_scheduled_jobs SET active = 0 WHERE id = ?1",
                            params![id],
                        )
                        .unwrap_or(0);
                    return (
                        if n > 0 {
                            format!("Cancelled job {id}.")
                        } else {
                            format!("Job {id} not found.")
                        },
                        None,
                    );
                }
                return ("Usage: /job cancel <id>".into(), None);
            }
            let jobs = ctx.scheduler.list_active_jobs(None).unwrap_or_default();
            if jobs.is_empty() {
                ("No active scheduled jobs.".into(), None)
            } else {
                let lines: Vec<String> = jobs
                    .iter()
                    .map(|j| {
                        format!(
                            "#{} [{}] {} ({})",
                            j.job_id, j.schedule_type, j.name, j.job_type
                        )
                    })
                    .collect();
                (lines.join("\n"), None)
            }
        }
        "memory" => handle_memory_cmd(ctx, chat_id, args).await,
        "webhooks" => (
            format!(
                "HTTP listener port: {}\nGitHub webhook enabled: {}\nGeneric webhook enabled: {}",
                ctx.config.webhook_port,
                !ctx.config.github_webhook_secret.is_empty(),
                !ctx.config.generic_webhook_secret.is_empty()
            ),
            None,
        ),
        "github" => {
            let parts: Vec<&str> = args.split_whitespace().collect();
            if parts.first().copied() == Some("add") && parts.len() >= 2 {
                if let Some((owner, repo)) = parts[1].split_once('/') {
                    let token = std::env::var("GITHUB_TOKEN").unwrap_or_default();
                    if token.is_empty() {
                        return (
                            "Set GITHUB_TOKEN in .env to manage repo webhooks.".into(),
                            None,
                        );
                    }
                    let url = format!(
                        "http://127.0.0.1:{}/webhook/github",
                        ctx.config.webhook_port
                    );
                    match register_webhook(
                        owner,
                        repo,
                        &token,
                        &url,
                        &ctx.config.github_webhook_secret,
                    )
                    .await
                    {
                        Ok(id) => (
                            format!("Registered GitHub webhook #{id} on {owner}/{repo}."),
                            None,
                        ),
                        Err(e) => (format!("GitHub API error: {e}"), None),
                    }
                } else {
                    ("Usage: /github add owner/repo".into(), None)
                }
            } else {
                let repos = ctx
                    .config
                    .get_user_config(chat_id)
                    .map(|u| u.github_repos.join(", "))
                    .unwrap_or_default();
                (
                    format!(
                        "Configured GitHub repos: {}",
                        if repos.is_empty() { "none" } else { &repos }
                    ),
                    None,
                )
            }
        }
        "notifications" => (
            "Notification routing uses canonical Workshop channels and bindings (`/v1/client/*`)."
                .into(),
            None,
        ),
        "review" => (
            "PR reviews trigger automatically on configured GitHub webhooks or via `spear` CLI."
                .into(),
            None,
        ),
        _ => ("Unhandled command.".into(), None),
    }
}

async fn handle_memory_cmd(
    ctx: &TelegramBotContext,
    chat_id: i64,
    args: &str,
) -> (String, Option<Value>) {
    let Some(mem) = &ctx.memory else {
        return ("Memory system is disabled.".into(), None);
    };
    let scope = format!("tg_{chat_id}");
    let mut parts = args.splitn(2, char::is_whitespace);
    let sub = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let rest = parts.next().unwrap_or("").trim();

    match sub.as_str() {
        "" | "stats" => match mem.stats(&scope) {
            Ok(s) => (
                format!(
                    "Memory Stats ({scope})\nTotal: {} (facts: {}, episodes: {})",
                    s.total, s.facts, s.episodes
                ),
                Some(json!({
                    "inline_keyboard": [
                        [{ "text": "Refresh stats", "callback_data": "mem:stats" }]
                    ]
                })),
            ),
            Err(e) => (format!("Memory error: {e}"), None),
        },
        "search" if !rest.is_empty() => {
            match mem
                .search_scoped(&scope, rest, None, 10, ctx.config.memory_search_floor)
                .await
            {
                Ok(hits) if hits.is_empty() => ("No matching facts found.".into(), None),
                Ok(hits) => {
                    let lines: Vec<String> = hits
                        .iter()
                        .map(|h| format!("- {} ({:.2})", h.record.content, h.adjusted_score))
                        .collect();
                    (lines.join("\n"), None)
                }
                Err(e) => (format!("Memory search failed: {e}"), None),
            }
        }
        "clear" => match mem.delete_all_for_user(&scope) {
            Ok(n) => (format!("Cleared {n} memory record(s)."), None),
            Err(e) => (format!("Failed clearing memory: {e}"), None),
        },
        _ => ("Usage: /memory [stats|search <query>|clear]".into(), None),
    }
}

pub async fn dispatch_callback(
    ctx: &TelegramBotContext,
    chat_id: i64,
    user_id: i64,
    data: &str,
) -> String {
    if !ctx.is_authorized_user(user_id) {
        return "Unauthorized.".into();
    }
    if !ctx.has_valid_totp_session(user_id) {
        return "Two-factor authentication required. Run a command and enter your 6-digit code."
            .into();
    }

    if data == "models:refresh" {
        return "Refreshed curated model list.".into();
    }
    if let Some(m) = data.strip_prefix("model:") {
        let _ = ctx.sessions.set_setting(&format!("model:{chat_id}"), m);
        return format!("Model set to {m}.");
    }
    if let Some(b) = data.strip_prefix("backend:") {
        let norm = b.trim().to_ascii_lowercase();
        if SUPPORTED_BACKENDS.contains(&norm.as_str()) {
            let _ = ctx
                .sessions
                .set_setting(&format!("backend:{chat_id}"), &norm);
            return format!("Backend set to {norm}.");
        }
        return format!("Unknown backend: {b}");
    }
    if let Some(v) = data.strip_prefix("voice:") {
        let _ = ctx
            .sessions
            .set_setting(&format!("voice_name:{chat_id}"), v);
        let _ = ctx
            .sessions
            .set_setting(&format!("voice_mode:{chat_id}"), "on");
        return format!("Voice set to {v}.");
    }
    if let Some(ws) = data.strip_prefix("ws:") {
        let _ = ctx
            .sessions
            .set_setting(&format!("workspace:{chat_id}"), ws);
        return format!("Workspace set to {ws}.");
    }
    if data == "mem:stats" {
        let (txt, _) = handle_memory_cmd(ctx, chat_id, "stats").await;
        return txt;
    }
    let _ = Utc::now();
    "OK".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use spear_core::internal_api::InternalAPIAuth;
    use tempfile::tempdir;

    #[tokio::test]
    async fn command_parser_and_authorization_work() {
        assert_eq!(
            parse_command("/model@spear_bot opus"),
            Some(("model".into(), "opus".into()))
        );
        let dir = tempdir().unwrap();
        let mut cfg = Config::default_for_tests(dir.path());
        cfg.allowed_user_ids.insert(1001);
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
            sessions,
            coord,
            pool,
            sched,
            None,
            None,
        );

        let (denied, _) = dispatch_command(&ctx, 9999, 9999, "help", "").await;
        assert!(denied.contains("not authorized"));

        let (help, _) = dispatch_command(&ctx, 1001, 1001, "help", "").await;
        assert!(help.contains("Spear"));

        let (switched, _) = dispatch_command(&ctx, 1001, 1001, "backend", "codex").await;
        assert!(switched.contains("codex"));
    }
}
