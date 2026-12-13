//! Claude Code CLI stream-json subprocess backend.

use crate::backend::{
    AgentBackend, AgentResponse, AgentRuntimeIdentity, BackendError, PromptInput, StreamEvent,
    TraceEntry, TraceKind, sanitize_agent_environment, trace_secret_values,
};
use async_trait::async_trait;
use serde_json::Value;
use spear_core::backend_registry::resolve_backend_command;
use spear_core::config::WorkspaceConfig;
use spear_core::subprocess_identity::{subprocess_spawn_cwd, wrap_command_for_target_user};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;

const PARTIAL_YIELD_MIN_GROWTH: usize = 100;

pub struct ClaudeCodeBackend {
    model: String,
    workspace: PathBuf,
    timeout_seconds: u64,
    turn_deadline_seconds: u64,
    effort_level: String,
    autocompact_pct: u32,
    workspace_config: Option<WorkspaceConfig>,
    data_dir: PathBuf,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout_lines: Option<tokio::io::Lines<BufReader<ChildStdout>>>,
    session_id: Option<String>,
    session_started_at: Option<Instant>,
    last_os_user: Option<String>,
}

impl ClaudeCodeBackend {
    pub fn new(
        model: impl Into<String>,
        workspace: PathBuf,
        timeout_seconds: u64,
        turn_deadline_seconds: u64,
        effort_level: impl Into<String>,
        autocompact_pct: u32,
        workspace_config: Option<WorkspaceConfig>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            model: model.into(),
            workspace,
            timeout_seconds,
            turn_deadline_seconds,
            effort_level: effort_level.into(),
            autocompact_pct,
            workspace_config,
            data_dir,
            child: None,
            stdin: None,
            stdout_lines: None,
            session_id: None,
            session_started_at: None,
            last_os_user: None,
        }
    }

    fn effective_model(&self) -> &str {
        self.workspace_config
            .as_ref()
            .and_then(|c| c.model.as_deref())
            .unwrap_or(&self.model)
    }

    fn effective_timeout(&self) -> u64 {
        self.workspace_config
            .as_ref()
            .and_then(|c| c.timeout)
            .unwrap_or(self.timeout_seconds)
    }

    async fn ensure_spawned(
        &mut self,
        identity: Option<&AgentRuntimeIdentity>,
    ) -> Result<Vec<String>, BackendError> {
        if self.child.is_some() {
            return Ok(Vec::new());
        }
        let binary = resolve_backend_command("claude", true)
            .map_err(|e| BackendError(format!("Claude CLI not found: {e}")))?;

        let args = vec![
            binary,
            "--bare".to_string(),
            "--input-format".to_string(),
            "stream-json".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--verbose".to_string(),
            "--include-partial-messages".to_string(),
            "--model".to_string(),
            self.effective_model().to_string(),
            "--effort".to_string(),
            self.effort_level.clone(),
            "--permission-mode".to_string(),
            "bypassPermissions".to_string(),
        ];

        let mut base_env: BTreeMap<String, String> = std::env::vars().collect();
        if let Some(ref wc) = self.workspace_config {
            for (k, v) in &wc.env {
                base_env.insert(k.clone(), v.clone());
            }
        }
        if self.autocompact_pct > 0 {
            base_env.insert(
                "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE".into(),
                self.autocompact_pct.to_string(),
            );
        }
        let os_user = identity.and_then(|i| i.os_user.as_deref());
        let effective_user = os_user.unwrap_or("spear");
        let clean_env = sanitize_agent_environment(
            &base_env,
            &self.data_dir,
            effective_user,
            identity.and_then(|i| i.internal_api_secret.as_deref()),
        );
        let secrets = trace_secret_values(&clean_env);

        let final_cmd = match os_user {
            Some(target) => wrap_command_for_target_user(
                &args,
                target,
                &self.workspace,
                &[
                    "SPEAR_WEBHOOK_SECRET",
                    "TMPDIR",
                    "CLAUDE_CONFIG_DIR",
                    "ANTHROPIC_API_KEY",
                    "ANTHROPIC_BASE_URL",
                    "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE",
                ],
            ),
            None => args,
        };
        let cwd = subprocess_spawn_cwd(&self.workspace, os_user);

        let mut cmd = Command::new(&final_cmd[0]);
        cmd.args(&final_cmd[1..])
            .env_clear()
            .envs(&clean_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        // Spawn in its own process group so force_kill can reap the tree
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| BackendError(format!("Claude startup failed: {e}")))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().map(|s| BufReader::new(s).lines());
        self.child = Some(child);
        self.stdin = stdin;
        self.stdout_lines = stdout;
        self.session_started_at = Some(Instant::now());
        self.last_os_user = os_user.map(str::to_string);
        Ok(secrets)
    }
}

#[async_trait]
impl AgentBackend for ClaudeCodeBackend {
    fn backend_name(&self) -> &'static str {
        "claude"
    }

    fn model(&self) -> &str {
        self.effective_model()
    }

    fn provider(&self) -> &str {
        "anthropic"
    }

    fn workspace(&self) -> &Path {
        &self.workspace
    }

    fn timeout_seconds(&self) -> u64 {
        self.effective_timeout()
    }

    fn is_alive(&self) -> bool {
        self.child.is_some()
    }

    fn session_id(&self) -> Option<String> {
        self.session_id.clone()
    }

    fn session_started_at(&self) -> Option<Instant> {
        self.session_started_at
    }

    async fn send(
        &mut self,
        prompt: PromptInput,
        identity: Option<&AgentRuntimeIdentity>,
        tx: mpsc::Sender<StreamEvent>,
    ) -> Result<(), BackendError> {
        let secrets = self.ensure_spawned(identity).await?;
        let started = Instant::now();
        let content_val = match prompt {
            PromptInput::Text(t) => serde_json::json!([{"type": "text", "text": t}]),
            PromptInput::Blocks(b) => Value::Array(b),
        };
        let msg_line = serde_json::json!({
            "type": "user",
            "message": { "role": "user", "content": content_val }
        })
        .to_string();

        let Some(stdin) = self.stdin.as_mut() else {
            return Err(BackendError("Claude stdin closed".into()));
        };
        stdin
            .write_all(format!("{msg_line}\n").as_bytes())
            .await
            .map_err(|e| BackendError(format!("Claude write failed: {e}")))?;
        stdin
            .flush()
            .await
            .map_err(|e| BackendError(format!("Claude flush failed: {e}")))?;

        let read_timeout = Duration::from_secs(self.effective_timeout().saturating_mul(3).max(30));
        let deadline = started + Duration::from_secs(self.turn_deadline_seconds);
        let mut accumulated_parts: Vec<String> = Vec::new();
        let mut partial_text = String::new();
        let mut last_yield_len = 0usize;

        loop {
            let now = Instant::now();
            if now >= deadline {
                self.force_kill();
                let _ = tx
                    .send(StreamEvent::done(AgentResponse::err(
                        "Turn deadline exceeded",
                        self.session_id.clone(),
                        started.elapsed().as_millis() as u64,
                    )))
                    .await;
                return Ok(());
            }
            let wait = read_timeout.min(deadline - now);
            let lines = self
                .stdout_lines
                .as_mut()
                .ok_or_else(|| BackendError("Claude stdout missing".into()))?;
            let line_res = tokio::time::timeout(wait, lines.next_line()).await;
            let line = match line_res {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) => {
                    self.force_kill();
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            "Claude process ended unexpectedly",
                            self.session_id.clone(),
                            started.elapsed().as_millis() as u64,
                        )))
                        .await;
                    return Ok(());
                }
                Ok(Err(e)) => {
                    self.force_kill();
                    return Err(BackendError(format!("Claude stdout error: {e}")));
                }
                Err(_) => {
                    self.force_kill();
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            "Claude read timed out",
                            self.session_id.clone(),
                            started.elapsed().as_millis() as u64,
                        )))
                        .await;
                    return Ok(());
                }
            };

            let Ok(event) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let ev_type = event.get("type").and_then(Value::as_str).unwrap_or("");
            match ev_type {
                "system" => {
                    if let Some(sid) = event.get("session_id").and_then(Value::as_str) {
                        self.session_id = Some(sid.to_string());
                    }
                }
                "stream_event" => {
                    if let Some(delta) = event.pointer("/event/delta")
                        && delta.get("type").and_then(Value::as_str) == Some("text_delta")
                        && let Some(t) = delta.get("text").and_then(Value::as_str)
                    {
                        partial_text.push_str(t);
                        if partial_text.len().saturating_sub(last_yield_len)
                            >= PARTIAL_YIELD_MIN_GROWTH
                        {
                            last_yield_len = partial_text.len();
                            let preview = if accumulated_parts.is_empty() {
                                partial_text.clone()
                            } else {
                                format!("{}\n\n{}", accumulated_parts.join("\n\n"), partial_text)
                            };
                            let _ = tx.send(StreamEvent::text(preview)).await;
                        }
                    }
                }
                "assistant" => {
                    partial_text.clear();
                    last_yield_len = 0;
                    if let Some(blocks) =
                        event.pointer("/message/content").and_then(Value::as_array)
                    {
                        for block in blocks {
                            match block.get("type").and_then(Value::as_str).unwrap_or("") {
                                "text" => {
                                    if let Some(t) = block.get("text").and_then(Value::as_str)
                                        && !t.is_empty()
                                    {
                                        accumulated_parts.push(t.to_string());
                                        let _ = tx
                                            .send(StreamEvent::text(accumulated_parts.join("\n\n")))
                                            .await;
                                    }
                                }
                                "tool_use" => {
                                    let tool_use_id = block
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string();
                                    let tool_name = block
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string();
                                    let input = block.get("input").cloned().unwrap_or(Value::Null);
                                    let is_diff = input.get("old_string").is_some()
                                        && input.get("new_string").is_some();
                                    let detail =
                                        serde_json::to_string_pretty(&input).unwrap_or_default();
                                    let entry = TraceEntry {
                                        kind: TraceKind::ToolCall,
                                        tool_use_id,
                                        summary: format!("Tool call: {tool_name}"),
                                        detail,
                                        tool_name,
                                        is_diff,
                                        is_error: false,
                                    }
                                    .truncated(&secrets);
                                    let _ = tx.send(StreamEvent::trace(entry)).await;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                "user" => {
                    if let Some(blocks) =
                        event.pointer("/message/content").and_then(Value::as_array)
                    {
                        for block in blocks {
                            if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                                let tool_use_id = block
                                    .get("tool_use_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let is_error = block
                                    .get("is_error")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                let detail = match block.get("content") {
                                    Some(Value::String(s)) => s.clone(),
                                    Some(v) => serde_json::to_string_pretty(v).unwrap_or_default(),
                                    None => String::new(),
                                };
                                let entry = TraceEntry {
                                    kind: TraceKind::ToolResult,
                                    tool_use_id,
                                    summary: if is_error {
                                        "Tool error".into()
                                    } else {
                                        "Tool result".into()
                                    },
                                    detail,
                                    tool_name: String::new(),
                                    is_diff: false,
                                    is_error,
                                }
                                .truncated(&secrets);
                                let _ = tx.send(StreamEvent::trace(entry)).await;
                            }
                        }
                    }
                }
                "result" => {
                    let is_err = event
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let duration_ms = started.elapsed().as_millis() as u64;
                    if is_err {
                        let err_msg = event
                            .get("result")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .or_else(|| {
                                event.get("errors").and_then(Value::as_array).map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join("; ")
                                })
                            })
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "no error detail provided".into());
                        let _ = tx
                            .send(StreamEvent::done(AgentResponse::err(
                                err_msg,
                                self.session_id.clone(),
                                duration_ms,
                            )))
                            .await;
                    } else {
                        let final_text = if !accumulated_parts.is_empty() {
                            accumulated_parts.join("\n\n")
                        } else {
                            event
                                .get("result")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string()
                        };
                        let _ = tx
                            .send(StreamEvent::done(AgentResponse::ok(
                                final_text,
                                self.session_id.clone(),
                                duration_ms,
                            )))
                            .await;
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
    }

    async fn change_workspace(
        &mut self,
        new_workspace: PathBuf,
        workspace_config: Option<WorkspaceConfig>,
    ) -> Result<(), BackendError> {
        self.shutdown().await?;
        self.workspace = new_workspace;
        self.workspace_config = workspace_config;
        Ok(())
    }

    async fn restart(&mut self) -> Result<(), BackendError> {
        self.shutdown().await
    }

    async fn shutdown(&mut self) -> Result<(), BackendError> {
        self.stdin.take();
        self.stdout_lines.take();
        if let Some(mut child) = self.child.take() {
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
                }
            }
            match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
                Ok(_) => {}
                Err(_) => {
                    if let Some(pid) = child.id() {
                        unsafe {
                            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                        }
                    }
                    let _ = child.kill().await;
                }
            }
        }
        self.session_id = None;
        self.session_started_at = None;
        Ok(())
    }

    fn force_kill(&mut self) {
        self.stdin.take();
        self.stdout_lines.take();
        if let Some(mut child) = self.child.take() {
            if let Some(pid) = child.id() {
                if let Some(ref user) = self.last_os_user {
                    let _ = std::process::Command::new("sudo")
                        .args(["-n", "-u", user, "/bin/kill", "-9", &format!("-{pid}")])
                        .output();
                }
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.start_kill();
        }
        self.session_id = None;
        self.session_started_at = None;
    }
}
