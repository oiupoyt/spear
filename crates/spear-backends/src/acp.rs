//! Shared ACP JSON-RPC stdio backend driving Goose and OpenCode.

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

const COMPLETION_DRAIN_WINDOW: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpFlavor {
    Goose,
    OpenCode,
}

pub fn goose_provider_id(provider: &str) -> &str {
    match provider {
        "deepseek" => "custom_deepseek",
        other => other,
    }
}

pub fn goose_model_id(model: &str, provider: &str) -> String {
    if provider == "anthropic" {
        match model {
            "sonnet" => "claude-sonnet-4-6".into(),
            "opus" => "claude-opus-4-8".into(),
            "haiku" => "claude-haiku-4-5".into(),
            other => other.to_string(),
        }
    } else {
        model.to_string()
    }
}

pub fn concat_opencode_text(prev: &str, new: &str) -> String {
    if prev.is_empty() {
        return new.to_string();
    }
    let prev_ends_sent = prev.ends_with('.') || prev.ends_with('!') || prev.ends_with('?');
    let new_starts_upper = new.chars().next().is_some_and(char::is_uppercase);
    if prev_ends_sent && new_starts_upper {
        format!("{prev} {new}")
    } else {
        format!("{prev}{new}")
    }
}

pub struct AcpBackend {
    flavor: AcpFlavor,
    model: String,
    provider: String,
    workspace: PathBuf,
    timeout_seconds: u64,
    turn_deadline_seconds: u64,
    workspace_config: Option<WorkspaceConfig>,
    data_dir: PathBuf,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout_lines: Option<tokio::io::Lines<BufReader<ChildStdout>>>,
    session_id: Option<String>,
    supports_image_input: bool,
    session_started_at: Option<Instant>,
    next_rpc_id: i64,
    last_os_user: Option<String>,
}

impl AcpBackend {
    pub fn new(
        flavor: AcpFlavor,
        model: impl Into<String>,
        provider: impl Into<String>,
        workspace: PathBuf,
        timeout_seconds: u64,
        turn_deadline_seconds: u64,
        workspace_config: Option<WorkspaceConfig>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            flavor,
            model: model.into(),
            provider: provider.into(),
            workspace,
            timeout_seconds,
            turn_deadline_seconds,
            workspace_config,
            data_dir,
            child: None,
            stdin: None,
            stdout_lines: None,
            session_id: None,
            supports_image_input: false,
            session_started_at: None,
            next_rpc_id: 1,
            last_os_user: None,
        }
    }

    fn alloc_id(&mut self) -> i64 {
        let id = self.next_rpc_id;
        self.next_rpc_id += 1;
        id
    }

    async fn send_rpc(&mut self, msg: &Value) -> Result<(), BackendError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| BackendError("ACP stdin closed".into()))?;
        let line = serde_json::to_string(msg)
            .map_err(|e| BackendError(format!("ACP serialize error: {e}")))?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| BackendError(format!("ACP write failed: {e}")))?;
        stdin
            .flush()
            .await
            .map_err(|e| BackendError(format!("ACP flush failed: {e}")))?;
        Ok(())
    }

    async fn read_rpc_response(
        &mut self,
        expected_id: i64,
        timeout: Duration,
    ) -> Result<Value, BackendError> {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(BackendError("ACP handshake timed out".into()));
            }
            let lines = self
                .stdout_lines
                .as_mut()
                .ok_or_else(|| BackendError("ACP stdout closed".into()))?;
            let line = tokio::time::timeout(deadline - now, lines.next_line())
                .await
                .map_err(|_| BackendError("ACP handshake timed out".into()))?
                .map_err(|e| BackendError(format!("ACP stdout error: {e}")))?
                .ok_or_else(|| BackendError("ACP process exited during handshake".into()))?;
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if val.get("id").and_then(Value::as_i64) == Some(expected_id) {
                if let Some(err) = val.get("error") {
                    return Err(BackendError(format!("ACP RPC error: {err}")));
                }
                return Ok(val.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    async fn ensure_spawned(
        &mut self,
        identity: Option<&AgentRuntimeIdentity>,
    ) -> Result<Vec<String>, BackendError> {
        if self.child.is_some() {
            return Ok(Vec::new());
        }
        let backend_id = self.backend_name();
        let binary = resolve_backend_command(backend_id, true)
            .map_err(|e| BackendError(format!("{backend_id} CLI not found: {e}")))?;
        let args = match self.flavor {
            AcpFlavor::Goose => vec![
                binary,
                "acp".into(),
                "--with-builtin".into(),
                "developer".into(),
            ],
            AcpFlavor::OpenCode => vec![binary, "acp".into()],
        };

        let mut base_env: BTreeMap<String, String> = std::env::vars().collect();
        if let Some(ref wc) = self.workspace_config {
            for (k, v) in &wc.env {
                base_env.insert(k.clone(), v.clone());
            }
        }

        let preserve: &[&str] = match self.flavor {
            AcpFlavor::Goose => {
                base_env.insert(
                    "GOOSE_MODEL".into(),
                    goose_model_id(&self.model, &self.provider),
                );
                base_env.insert(
                    "GOOSE_PROVIDER".into(),
                    goose_provider_id(&self.provider).to_string(),
                );
                base_env.insert("CONTEXT_FILE_NAMES".into(), "[]".into());
                &[
                    "GOOSE_MODEL",
                    "GOOSE_PROVIDER",
                    "CONTEXT_FILE_NAMES",
                    "ANTHROPIC_API_KEY",
                    "OPENAI_API_KEY",
                    "GOOGLE_API_KEY",
                    "OPENROUTER_API_KEY",
                    "DEEPSEEK_API_KEY",
                    "ANTHROPIC_HOST",
                    "OPENAI_HOST",
                    "OPENAI_BASE_PATH",
                    "OLLAMA_HOST",
                    "SPEAR_WEBHOOK_SECRET",
                    "TMPDIR",
                ]
            }
            AcpFlavor::OpenCode => {
                let disabled_dir = self.data_dir.join("opencode-context-disabled");
                let _ = std::fs::create_dir_all(&disabled_dir);
                base_env.insert("OPENCODE_DISABLE_CLAUDE_CODE_PROMPT".into(), "1".into());
                base_env.insert("OPENCODE_DISABLE_PROJECT_CONFIG".into(), "1".into());
                base_env.insert(
                    "OPENCODE_CONFIG_DIR".into(),
                    disabled_dir.to_string_lossy().into_owned(),
                );
                base_env.insert(
                    "OPENCODE_CONFIG_CONTENT".into(),
                    serde_json::json!({ "model": self.model }).to_string(),
                );
                &[
                    "OPENCODE_DISABLE_CLAUDE_CODE_PROMPT",
                    "OPENCODE_DISABLE_PROJECT_CONFIG",
                    "OPENCODE_CONFIG_DIR",
                    "OPENCODE_CONFIG_CONTENT",
                    "ANTHROPIC_API_KEY",
                    "OPENAI_API_KEY",
                    "GOOGLE_API_KEY",
                    "OPENROUTER_API_KEY",
                    "DEEPSEEK_API_KEY",
                    "SPEAR_WEBHOOK_SECRET",
                    "TMPDIR",
                ]
            }
        };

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
            Some(target) => wrap_command_for_target_user(&args, target, &self.workspace, preserve),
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
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| BackendError(format!("{backend_id} startup failed: {e}")))?;
        self.stdin = child.stdin.take();
        self.stdout_lines = child.stdout.take().map(|s| BufReader::new(s).lines());
        self.child = Some(child);
        self.session_started_at = Some(Instant::now());
        self.last_os_user = os_user.map(str::to_string);

        // 1. initialize (Goose uses "v1", OpenCode uses integer 1)
        let init_id = self.alloc_id();
        let proto_ver = match self.flavor {
            AcpFlavor::Goose => Value::String("v1".into()),
            AcpFlavor::OpenCode => Value::Number(1.into()),
        };
        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": proto_ver,
                "clientInfo": { "name": "spear", "version": env!("CARGO_PKG_VERSION") }
            }
        }))
        .await?;
        let init_res = self
            .read_rpc_response(init_id, Duration::from_secs(30))
            .await?;
        self.supports_image_input = init_res
            .pointer("/agentCapabilities/promptCapabilities/image")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        // 2. session/new
        let sess_id_req = self.alloc_id();
        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": sess_id_req,
            "method": "session/new",
            "params": {
                "cwd": self.workspace.to_string_lossy(),
                "mcpServers": []
            }
        }))
        .await?;
        let sess_res = self
            .read_rpc_response(sess_id_req, Duration::from_secs(30))
            .await?;
        let sid = sess_res
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| BackendError("ACP session/new missing sessionId".into()))?;
        self.session_id = Some(sid.to_string());
        Ok(secrets)
    }

    fn build_acp_prompt(&self, prompt: PromptInput) -> Vec<Value> {
        match prompt {
            PromptInput::Text(t) => vec![serde_json::json!({ "type": "text", "text": t })],
            PromptInput::Blocks(blocks) => blocks
                .into_iter()
                .filter_map(|b| {
                    let btype = b.get("type").and_then(Value::as_str)?;
                    if btype == "text" {
                        Some(serde_json::json!({
                            "type": "text",
                            "text": b.get("text").and_then(Value::as_str).unwrap_or("")
                        }))
                    } else if btype == "image" && self.supports_image_input {
                        let media = b
                            .pointer("/source/media_type")
                            .and_then(Value::as_str)
                            .unwrap_or("image/png");
                        let data = b.pointer("/source/data").and_then(Value::as_str)?;
                        Some(serde_json::json!({
                            "type": "image",
                            "mimeType": media,
                            "data": data
                        }))
                    } else {
                        None
                    }
                })
                .collect(),
        }
    }

    async fn handle_server_request(&mut self, msg: &Value) -> Result<(), BackendError> {
        let Some(server_id) = msg.get("id").cloned() else {
            return Ok(());
        };
        let options = msg
            .pointer("/params/options")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let chosen = options
            .iter()
            .find(|o| o.get("optionId").and_then(Value::as_str) == Some("allow_always"))
            .or_else(|| {
                options
                    .iter()
                    .find(|o| o.get("optionId").and_then(Value::as_str) == Some("allow_once"))
            })
            .or_else(|| options.first())
            .and_then(|o| o.get("optionId").and_then(Value::as_str))
            .unwrap_or("allow_once");

        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": server_id,
            "result": {
                "outcome": {
                    "outcome": "selected",
                    "optionId": chosen
                }
            }
        }))
        .await
    }
}

#[async_trait]
impl AgentBackend for AcpBackend {
    fn backend_name(&self) -> &'static str {
        match self.flavor {
            AcpFlavor::Goose => "goose",
            AcpFlavor::OpenCode => "opencode",
        }
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn provider(&self) -> &str {
        &self.provider
    }

    fn workspace(&self) -> &Path {
        &self.workspace
    }

    fn timeout_seconds(&self) -> u64 {
        self.timeout_seconds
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
        let sid = self
            .session_id
            .clone()
            .ok_or_else(|| BackendError("ACP session missing".into()))?;
        let prompt_id = self.alloc_id();
        let acp_prompt = self.build_acp_prompt(prompt);

        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": prompt_id,
            "method": "session/prompt",
            "params": {
                "sessionId": sid,
                "prompt": acp_prompt
            }
        }))
        .await?;

        let read_timeout = Duration::from_secs(self.timeout_seconds.saturating_mul(3).max(30));
        let deadline = started + Duration::from_secs(self.turn_deadline_seconds);
        let mut text = String::new();
        let mut draining_until: Option<Instant> = None;

        loop {
            let now = Instant::now();
            if let Some(drain_end) = draining_until
                && now >= drain_end
            {
                let _ = tx
                    .send(StreamEvent::done(AgentResponse::ok(
                        text,
                        self.session_id.clone(),
                        started.elapsed().as_millis() as u64,
                    )))
                    .await;
                return Ok(());
            }
            if now >= deadline {
                self.force_kill();
                let _ = tx
                    .send(StreamEvent::done(AgentResponse::err(
                        "ACP turn deadline exceeded",
                        self.session_id.clone(),
                        started.elapsed().as_millis() as u64,
                    )))
                    .await;
                return Ok(());
            }

            let wait = match draining_until {
                Some(d) => d.saturating_duration_since(now),
                None => read_timeout.min(deadline - now),
            };
            let lines = self
                .stdout_lines
                .as_mut()
                .ok_or_else(|| BackendError("ACP stdout missing".into()))?;
            let line = match tokio::time::timeout(wait, lines.next_line()).await {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) => {
                    if draining_until.is_some() {
                        let _ = tx
                            .send(StreamEvent::done(AgentResponse::ok(
                                text,
                                self.session_id.clone(),
                                started.elapsed().as_millis() as u64,
                            )))
                            .await;
                        return Ok(());
                    }
                    self.force_kill();
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            "ACP process ended unexpectedly",
                            self.session_id.clone(),
                            started.elapsed().as_millis() as u64,
                        )))
                        .await;
                    return Ok(());
                }
                Ok(Err(e)) => {
                    self.force_kill();
                    return Err(BackendError(format!("ACP stdout error: {e}")));
                }
                Err(_) => {
                    if draining_until.is_some() {
                        let _ = tx
                            .send(StreamEvent::done(AgentResponse::ok(
                                text,
                                self.session_id.clone(),
                                started.elapsed().as_millis() as u64,
                            )))
                            .await;
                        return Ok(());
                    }
                    self.force_kill();
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            "ACP read timed out",
                            self.session_id.clone(),
                            started.elapsed().as_millis() as u64,
                        )))
                        .await;
                    return Ok(());
                }
            };

            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if msg.get("id").and_then(Value::as_i64) == Some(prompt_id) {
                if let Some(err) = msg.get("error") {
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            format!("ACP prompt error: {err}"),
                            self.session_id.clone(),
                            started.elapsed().as_millis() as u64,
                        )))
                        .await;
                    return Ok(());
                }
                if msg.get("result").is_some() {
                    draining_until = Some(Instant::now() + COMPLETION_DRAIN_WINDOW);
                    continue;
                }
            }
            if msg.get("method").is_some() && msg.get("id").is_some() {
                self.handle_server_request(&msg).await?;
                continue;
            }
            if msg.get("method").and_then(Value::as_str) == Some("session/update")
                && let Some(update) = msg.pointer("/params/update")
            {
                let su = update
                    .get("sessionUpdate")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if su == "agent_message_chunk" {
                    if let Some(delta) = update.pointer("/content/text").and_then(Value::as_str) {
                        text = match self.flavor {
                            AcpFlavor::Goose => format!("{text}{delta}"),
                            AcpFlavor::OpenCode => concat_opencode_text(&text, delta),
                        };
                        let _ = tx.send(StreamEvent::text(text.clone())).await;
                    }
                } else if su == "tool_call" || su == "tool_call_update" {
                    let status = update.get("status").and_then(Value::as_str).unwrap_or("");
                    if su == "tool_call" || status == "completed" || status == "failed" {
                        let kind = if su == "tool_call" {
                            TraceKind::ToolCall
                        } else {
                            TraceKind::ToolResult
                        };
                        let id = update
                            .get("toolCallId")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let title = update
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or(su)
                            .to_string();
                        let entry = TraceEntry {
                            kind,
                            tool_use_id: id,
                            summary: title.clone(),
                            detail: serde_json::to_string_pretty(update).unwrap_or_default(),
                            tool_name: title,
                            is_diff: false,
                            is_error: status == "failed",
                        }
                        .truncated(&secrets);
                        let _ = tx.send(StreamEvent::trace(entry)).await;
                    }
                }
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
                        .args(["-n", "-u", user, "/bin/kill", "-KILL", &format!("-{pid}")])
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
