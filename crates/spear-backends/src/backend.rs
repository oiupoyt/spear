//! Backend-neutral agent subprocess interface, stream types, context assembly, and env sanitization.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use spear_core::agent_failure::{AgentFailureKind, classify_agent_failure};
use spear_core::config::WorkspaceConfig;
use spear_core::context_authority::CONTEXT_AUTHORITY_CONTRACT;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::sync::mpsc;

pub const TRACE_SUMMARY_MAX_CHARS: usize = 200;
pub const TRACE_DETAIL_MAX_CHARS: usize = 4096;
pub const TRACE_TRUNCATION_MARKER: &str = " [truncated]";
pub const TRACE_SECRET_MIN_LENGTH: usize = 8;

pub const BUDGET_HOST_POLICY: usize = 8 * 1024;
pub const BUDGET_PRINCIPAL_POLICY: usize = 128 * 1024;
pub const BUDGET_AGENT_DEFINITION: usize = 32 * 1024;
pub const BUDGET_WORKSPACE_POLICY: usize = 32 * 1024;
pub const BUDGET_PERSONAL_PREFERENCES: usize = 128 * 1024;
pub const BUDGET_FILE_MEMORY: usize = 128 * 1024;
pub const BUDGET_SEMANTIC_RECALL: usize = 32 * 1024;
pub const BUDGET_CANONICAL_CONVERSATION: usize = 64 * 1024;
pub const BUDGET_CAPABILITY_GUIDANCE: usize = 24 * 1024;
pub const BUDGET_ATTEMPT_AUTHORITY: usize = 24 * 1024;
pub const BUDGET_CURRENT_INPUT: usize = 256 * 1024;
pub const FIRST_SESSION_CONTEXT_BUDGET_BYTES: usize = 512 * 1024;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct BackendError(pub String);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TraceKind {
    ToolCall,
    ToolResult,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceEntry {
    pub kind: TraceKind,
    pub tool_use_id: String,
    pub summary: String,
    pub detail: String,
    pub tool_name: String,
    pub is_diff: bool,
    pub is_error: bool,
}

impl TraceEntry {
    pub fn truncated(mut self, secrets: &[String]) -> Self {
        self.summary = scrub_trace_text(
            &truncate_chars(&self.summary, TRACE_SUMMARY_MAX_CHARS),
            secrets,
        );
        self.detail = scrub_trace_text(
            &truncate_chars(&self.detail, TRACE_DETAIL_MAX_CHARS),
            secrets,
        );
        self
    }
}

pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(TRACE_TRUNCATION_MARKER.chars().count());
    let prefix: String = text.chars().take(keep).collect();
    format!("{prefix}{TRACE_TRUNCATION_MARKER}")
}

pub fn trace_secret_values(env: &BTreeMap<String, String>) -> Vec<String> {
    let suffixes = ["_SECRET", "_TOKEN", "_KEY", "_PASSWORD"];
    env.iter()
        .filter(|(k, v)| {
            v.len() >= TRACE_SECRET_MIN_LENGTH
                && suffixes.iter().any(|s| k.to_ascii_uppercase().ends_with(s))
        })
        .map(|(_, v)| v.clone())
        .collect()
}

pub fn scrub_trace_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.len() >= TRACE_SECRET_MIN_LENGTH && out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentResponse {
    pub success: bool,
    pub text: String,
    pub session_id: Option<String>,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub failure_kind: Option<AgentFailureKind>,
}

impl AgentResponse {
    pub fn ok(text: impl Into<String>, session_id: Option<String>, duration_ms: u64) -> Self {
        Self {
            success: true,
            text: text.into(),
            session_id,
            duration_ms,
            error: None,
            failure_kind: None,
        }
    }

    pub fn err(error: impl Into<String>, session_id: Option<String>, duration_ms: u64) -> Self {
        let error = error.into();
        let kind = classify_agent_failure(Some(&error));
        Self {
            success: false,
            text: String::new(),
            session_id,
            duration_ms,
            error: Some(error),
            failure_kind: Some(kind),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StreamEvent {
    pub text_so_far: String,
    pub done: bool,
    pub response: Option<AgentResponse>,
    pub trace: Option<TraceEntry>,
}

impl StreamEvent {
    pub fn text(text_so_far: impl Into<String>) -> Self {
        Self {
            text_so_far: text_so_far.into(),
            done: false,
            response: None,
            trace: None,
        }
    }

    pub fn trace(entry: TraceEntry) -> Self {
        Self {
            text_so_far: String::new(),
            done: false,
            response: None,
            trace: Some(entry),
        }
    }

    pub fn done(response: AgentResponse) -> Self {
        Self {
            text_so_far: response.text.clone(),
            done: true,
            response: Some(response),
            trace: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum PromptInput {
    Text(String),
    Blocks(Vec<serde_json::Value>),
}

impl PromptInput {
    pub fn as_plain_text(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::Blocks(blocks) => blocks
                .iter()
                .filter_map(|b| {
                    if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                        b.get("text").and_then(|t| t.as_str()).map(str::to_string)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TurnContextInput {
    pub fresh_session: bool,
    pub semantic_recall: Option<String>,
    pub principal_policy: Option<String>,
    pub memory_status_line: Option<String>,
    pub personal_preferences: Option<String>,
    pub file_memory: Option<String>,
    pub workspace_system_prompt: Option<String>,
    pub canonical_conversation: Option<String>,
    pub capability_guidance: Option<String>,
    pub collaboration_context: Option<String>,
    pub agent_definition_context: Option<String>,
    pub foreign_workspace_reminder: Option<String>,
}

fn cap_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    format!("{}\n[truncated]", &text[..end])
}

pub const USER_MESSAGE_MARKER: &str = "[User's current message - respond to this:]";

/// Assemble backend-neutral turn context in canonical precedence order.
pub fn assemble_turn_context(ctx: &TurnContextInput, user_prompt: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref recall) = ctx.semantic_recall
        && !recall.trim().is_empty()
    {
        parts.push(cap_bytes(recall, BUDGET_SEMANTIC_RECALL));
    }
    if ctx.fresh_session {
        parts.push(cap_bytes(CONTEXT_AUTHORITY_CONTRACT, BUDGET_HOST_POLICY));
        if let Some(ref pp) = ctx.principal_policy
            && !pp.trim().is_empty()
        {
            parts.push(cap_bytes(pp, BUDGET_PRINCIPAL_POLICY));
        }
        if let Some(ref mem_status) = ctx.memory_status_line {
            parts.push(mem_status.clone());
        }
        if let Some(ref prefs) = ctx.personal_preferences
            && !prefs.trim().is_empty()
        {
            parts.push(cap_bytes(prefs, BUDGET_PERSONAL_PREFERENCES));
        }
        if let Some(ref fm) = ctx.file_memory
            && !fm.trim().is_empty()
        {
            parts.push(cap_bytes(fm, BUDGET_FILE_MEMORY));
        }
        if let Some(ref wsp_prompt) = ctx.workspace_system_prompt
            && !wsp_prompt.trim().is_empty()
        {
            parts.push(cap_bytes(wsp_prompt, BUDGET_WORKSPACE_POLICY));
        }
        if let Some(ref cap) = ctx.capability_guidance
            && !cap.trim().is_empty()
        {
            parts.push(cap_bytes(cap, BUDGET_CAPABILITY_GUIDANCE));
        }
    }
    if let Some(ref delta) = ctx.canonical_conversation
        && !delta.trim().is_empty()
    {
        parts.push(cap_bytes(delta, BUDGET_CANONICAL_CONVERSATION));
    }
    if let Some(ref collab) = ctx.collaboration_context
        && !collab.trim().is_empty()
    {
        parts.push(cap_bytes(collab, BUDGET_ATTEMPT_AUTHORITY));
    }
    if let Some(ref agent_ctx) = ctx.agent_definition_context
        && !agent_ctx.trim().is_empty()
    {
        parts.push(cap_bytes(agent_ctx, BUDGET_AGENT_DEFINITION));
    }
    parts.push(USER_MESSAGE_MARKER.to_string());
    if let Some(ref reminder) = ctx.foreign_workspace_reminder
        && !reminder.trim().is_empty()
    {
        parts.push(reminder.clone());
    }
    parts.push(cap_bytes(user_prompt, BUDGET_CURRENT_INPUT));
    parts.join("\n\n")
}

/// Strip sensitive outer-host credentials and inject scoped internal API secret + TMPDIR.
pub fn sanitize_agent_environment(
    base_env: &BTreeMap<String, String>,
    data_dir: &Path,
    effective_user: &str,
    internal_api_secret: Option<&str>,
) -> BTreeMap<String, String> {
    const STRIP_KEYS: &[&str] = &[
        "GH_TOKEN",
        "GENERIC_WEBHOOK_SECRET",
        "GITHUB_TOKEN",
        "GITHUB_WEBHOOK_SECRET",
        "KAI_WEBHOOK_SECRET",
        "SPEAR_WEBHOOK_SECRET",
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_WEBHOOK_SECRET",
        "WEBHOOK_SECRET",
    ];
    let mut env = base_env.clone();
    for k in STRIP_KEYS {
        env.remove(*k);
    }
    if let Some(secret) = internal_api_secret {
        env.insert("SPEAR_WEBHOOK_SECRET".to_string(), secret.to_string());
    }
    let tmpdir = data_dir.join("tmp").join(effective_user);
    let _ = std::fs::create_dir_all(&tmpdir);
    env.insert("TMPDIR".to_string(), tmpdir.to_string_lossy().into_owned());
    env
}

#[derive(Debug, Clone)]
pub struct AgentRuntimeIdentity {
    pub os_user: Option<String>,
    pub principal_id: Option<String>,
    pub runtime_profile_id: Option<String>,
    pub internal_api_secret: Option<String>,
}

#[async_trait]
pub trait AgentBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn model(&self) -> &str;
    fn provider(&self) -> &str;
    fn workspace(&self) -> &Path;
    fn timeout_seconds(&self) -> u64;
    fn is_alive(&self) -> bool;
    fn session_id(&self) -> Option<String>;
    fn session_started_at(&self) -> Option<std::time::Instant>;

    async fn send(
        &mut self,
        prompt: PromptInput,
        identity: Option<&AgentRuntimeIdentity>,
        tx: mpsc::Sender<StreamEvent>,
    ) -> Result<(), BackendError>;

    async fn change_workspace(
        &mut self,
        new_workspace: PathBuf,
        workspace_config: Option<WorkspaceConfig>,
    ) -> Result<(), BackendError>;

    async fn restart(&mut self) -> Result<(), BackendError>;
    async fn shutdown(&mut self) -> Result<(), BackendError>;
    fn force_kill(&mut self);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_webhook_and_github_tokens() {
        let mut base = BTreeMap::new();
        base.insert("PATH".into(), "/usr/bin".into());
        base.insert("GITHUB_TOKEN".into(), "secret-gh".into());
        base.insert("TELEGRAM_BOT_TOKEN".into(), "secret-tg".into());
        base.insert("WEBHOOK_SECRET".into(), "legacy".into());
        let tmp = tempfile::TempDir::new().unwrap();
        let clean = sanitize_agent_environment(&base, tmp.path(), "alice", Some("scoped-tok"));
        assert!(!clean.contains_key("GITHUB_TOKEN"));
        assert!(!clean.contains_key("TELEGRAM_BOT_TOKEN"));
        assert!(!clean.contains_key("WEBHOOK_SECRET"));
        assert_eq!(clean.get("SPEAR_WEBHOOK_SECRET").unwrap(), "scoped-tok");
        assert!(clean.get("TMPDIR").unwrap().ends_with("tmp/alice"));
    }
}
