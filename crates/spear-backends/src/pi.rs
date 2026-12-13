//! Pi JSONL RPC subprocess backend (`pi --mode rpc`).

use crate::backend::{
    AgentBackend, AgentResponse, AgentRuntimeIdentity, BackendError, PromptInput, StreamEvent,
    TraceEntry, TraceKind, sanitize_agent_environment, trace_secret_values,
};
use async_trait::async_trait;
use serde_json::Value;
use spear_core::backend_registry::resolve_backend_command;
use spear_core::config::{WorkspaceConfig, provider_key_var};
use spear_core::subprocess_identity::{subprocess_spawn_cwd, wrap_command_for_target_user};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;

pub struct PiBackend {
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
    prompt_seq: u64,
    last_os_user: Option<String>,
}

impl PiBackend {
    pub fn new(
        model: impl Into<String>,
        provider: impl Into<String>,
        workspace: PathBuf,
        timeout_seconds: u64,
        turn_deadline_seconds: u64,
        workspace_config: Option<WorkspaceConfig>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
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
            prompt_seq: 0,
            last_os_user: None,
        }
    }

    async fn send_jsonl(&mut self, msg: &Value) -> Result<(), BackendError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| BackendError("Pi stdin closed".into()))?;
        let line = serde_json::to_string(msg)
            .map_err(|e| BackendError(format!("Pi serialize error: {e}")))?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| BackendError(format!("Pi write failed: {e}")))?;
        stdin
            .flush()
            .await
            .map_err(|e| BackendError(format!("Pi flush failed: {e}")))?;
        Ok(())
    }

    async fn ensure_spawned(
        &mut self,
        identity: Option<&AgentRuntimeIdentity>,
    ) -> Result<Vec<String>, BackendError> {
        if self.child.is_some() {
            return Ok(Vec::new());
        }
        let binary = resolve_backend_command("pi", true)
            .map_err(|e| BackendError(format!("Pi CLI not found: {e}")))?;
        let args = vec![
            binary,
            "--mode".into(),
            "rpc".into(),
            "--provider".into(),
            self.provider.clone(),
            "--model".into(),
            self.model.clone(),
            "--no-approve".into(),
            "--no-extensions".into(),
            "--no-skills".into(),
            "--no-prompt-templates".into(),
            "--no-context-files".into(),
        ];

        let mut base_env: BTreeMap<String, String> = BTreeMap::new();
        for key in ["PATH", "HOME", "LANG", "TERM"] {
            if let Ok(v) = std::env::var(key) {
                base_env.insert(key.into(), v);
            }
        }
        if let Some(key_var) = provider_key_var(&self.provider)
            && let Ok(v) = std::env::var(key_var)
        {
            base_env.insert(key_var.into(), v);
        }
        if let Some(ref wc) = self.workspace_config {
            for (k, v) in &wc.env {
                base_env.insert(k.clone(), v.clone());
            }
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

        let mut preserve = vec!["SPEAR_WEBHOOK_SECRET", "TMPDIR"];
        if let Some(kv) = provider_key_var(&self.provider) {
            preserve.push(kv);
        }
        let final_cmd = match os_user {
            Some(target) => wrap_command_for_target_user(&args, target, &self.workspace, &preserve),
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
            .map_err(|e| BackendError(format!("Pi startup failed: {e}")))?;
        self.stdin = child.stdin.take();
        self.stdout_lines = child.stdout.take().map(|s| BufReader::new(s).lines());
        self.child = Some(child);
        self.session_started_at = Some(Instant::now());
        self.last_os_user = os_user.map(str::to_string);

        // Handshake: get_state
        self.send_jsonl(&serde_json::json!({
            "id": "spear-get_state-1",
            "type": "get_state"
        }))
        .await?;

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(BackendError("Pi get_state handshake timed out".into()));
            }
            let lines = self
                .stdout_lines
                .as_mut()
                .ok_or_else(|| BackendError("Pi stdout missing".into()))?;
            let line = tokio::time::timeout(deadline - now, lines.next_line())
                .await
                .map_err(|_| BackendError("Pi handshake timed out".into()))?
                .map_err(|e| BackendError(format!("Pi stdout error: {e}")))?
                .ok_or_else(|| BackendError("Pi process exited during handshake".into()))?;
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if val.get("id").and_then(Value::as_str) == Some("spear-get_state-1") {
                if let Some(state) = val.get("data").or_else(|| val.get("state")) {
                    self.session_id = state
                        .get("sessionId")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(inputs) = state.pointer("/model/input").and_then(Value::as_array) {
                        self.supports_image_input =
                            inputs.iter().any(|v| v.as_str() == Some("image"));
                    }
                }
                break;
            }
        }
        Ok(secrets)
    }
}

#[async_trait]
impl AgentBackend for PiBackend {
    fn backend_name(&self) -> &'static str {
        "pi"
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
        self.prompt_seq += 1;
        let req_id = format!("spear-prompt-{}", self.prompt_seq);

        let message_text = prompt.as_plain_text();
        let mut images = Vec::new();
        if let PromptInput::Blocks(blocks) = prompt
            && self.supports_image_input
        {
            for b in blocks {
                if b.get("type").and_then(Value::as_str) == Some("image")
                    && let Some(data) = b.pointer("/source/data").and_then(Value::as_str)
                {
                    let mime = b
                        .pointer("/source/media_type")
                        .and_then(Value::as_str)
                        .unwrap_or("image/png");
                    images.push(serde_json::json!({
                        "type": "image",
                        "data": data,
                        "mimeType": mime
                    }));
                }
            }
        }

        let mut payload = serde_json::json!({
            "id": req_id,
            "type": "prompt",
            "message": message_text
        });
        if !images.is_empty() {
            payload["images"] = Value::Array(images);
        }
        self.send_jsonl(&payload).await?;

        let read_timeout = Duration::from_secs(self.timeout_seconds);
        let deadline = started + Duration::from_secs(self.turn_deadline_seconds);
        let mut streamed = String::new();
        let mut assistant_text: Option<String> = None;
        let mut terminal_error: Option<String> = None;

        loop {
            let now = Instant::now();
            if now >= deadline {
                self.force_kill();
                let _ = tx
                    .send(StreamEvent::done(AgentResponse::err(
                        "Pi turn deadline exceeded",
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
                .ok_or_else(|| BackendError("Pi stdout missing".into()))?;
            let line = match tokio::time::timeout(wait, lines.next_line()).await {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) => {
                    self.force_kill();
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            "Pi process ended unexpectedly",
                            self.session_id.clone(),
                            started.elapsed().as_millis() as u64,
                        )))
                        .await;
                    return Ok(());
                }
                Ok(Err(e)) => {
                    self.force_kill();
                    return Err(BackendError(format!("Pi stdout error: {e}")));
                }
                Err(_) => {
                    self.force_kill();
                    let _ = tx
                        .send(StreamEvent::done(AgentResponse::err(
                            "Pi read timed out",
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
            let rtype = msg.get("type").and_then(Value::as_str).unwrap_or("");
            match rtype {
                "response" => {
                    if msg.get("id").and_then(Value::as_str) == Some(req_id.as_str())
                        && msg.get("success").and_then(Value::as_bool) == Some(false)
                    {
                        let err = msg
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("Pi prompt rejected")
                            .to_string();
                        terminal_error = Some(err);
                    }
                }
                "message_update" => {
                    if msg
                        .pointer("/assistantMessageEvent/type")
                        .and_then(Value::as_str)
                        == Some("text_delta")
                        && let Some(delta) = msg
                            .pointer("/assistantMessageEvent/delta")
                            .and_then(Value::as_str)
                    {
                        streamed.push_str(delta);
                        let _ = tx.send(StreamEvent::text(streamed.clone())).await;
                    }
                }
                "tool_execution_start" => {
                    let id = msg
                        .get("toolCallId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let name = msg
                        .get("toolName")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let entry = TraceEntry {
                        kind: TraceKind::ToolCall,
                        tool_use_id: id,
                        summary: format!("Tool call: {name}"),
                        detail: serde_json::to_string_pretty(&msg).unwrap_or_default(),
                        tool_name: name,
                        is_diff: false,
                        is_error: false,
                    }
                    .truncated(&secrets);
                    let _ = tx.send(StreamEvent::trace(entry)).await;
                }
                "tool_execution_end" => {
                    let id = msg
                        .get("toolCallId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let name = msg
                        .get("toolName")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let is_err = msg.get("isError").and_then(Value::as_bool).unwrap_or(false);
                    let entry = TraceEntry {
                        kind: TraceKind::ToolResult,
                        tool_use_id: id,
                        summary: if is_err {
                            format!("Tool error: {name}")
                        } else {
                            format!("Tool result: {name}")
                        },
                        detail: serde_json::to_string_pretty(&msg).unwrap_or_default(),
                        tool_name: name,
                        is_diff: false,
                        is_error: is_err,
                    }
                    .truncated(&secrets);
                    let _ = tx.send(StreamEvent::trace(entry)).await;
                }
                "message_end" => {
                    if let Some(message) = msg.get("message") {
                        if message.get("stopReason").and_then(Value::as_str) == Some("error") {
                            terminal_error = message
                                .get("errorMessage")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .or_else(|| Some("Pi message error".into()));
                        } else if let Some(blocks) =
                            message.get("content").and_then(Value::as_array)
                        {
                            let texts: Vec<&str> = blocks
                                .iter()
                                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                                .filter_map(|b| b.get("text").and_then(Value::as_str))
                                .collect();
                            if !texts.is_empty() {
                                assistant_text = Some(texts.join(""));
                            }
                        }
                    }
                }
                "auto_retry_end" => {
                    if msg.get("success").and_then(Value::as_bool) == Some(false) {
                        terminal_error = msg
                            .get("finalError")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .or_else(|| Some("Pi retry failed".into()));
                    }
                }
                "extension_error" | "extension_ui_request" => {
                    return Err(BackendError(format!("Pi RPC protocol error: {rtype}")));
                }
                "agent_settled" => {
                    let duration_ms = started.elapsed().as_millis() as u64;
                    if let Some(err) = terminal_error {
                        let _ = tx
                            .send(StreamEvent::done(AgentResponse::err(
                                err,
                                self.session_id.clone(),
                                duration_ms,
                            )))
                            .await;
                    } else {
                        let final_text = assistant_text.unwrap_or(streamed);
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
