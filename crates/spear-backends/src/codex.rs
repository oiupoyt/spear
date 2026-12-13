//! OpenAI Codex CLI app-server JSON-RPC 2.0 backend.

use crate::backend::{
    AgentBackend, AgentResponse, AgentRuntimeIdentity, BackendError, PromptInput, StreamEvent,
    TraceEntry, TraceKind, sanitize_agent_environment, trace_secret_values,
};
use async_trait::async_trait;
use base64::Engine;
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

pub struct CodexBackend {
    model: String,
    workspace: PathBuf,
    timeout_seconds: u64,
    turn_deadline_seconds: u64,
    effort_level: String,
    workspace_config: Option<WorkspaceConfig>,
    data_dir: PathBuf,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout_lines: Option<tokio::io::Lines<BufReader<ChildStdout>>>,
    thread_id: Option<String>,
    session_started_at: Option<Instant>,
    next_rpc_id: i64,
    last_os_user: Option<String>,
}

impl CodexBackend {
    pub fn new(
        model: impl Into<String>,
        workspace: PathBuf,
        timeout_seconds: u64,
        turn_deadline_seconds: u64,
        effort_level: impl Into<String>,
        workspace_config: Option<WorkspaceConfig>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            model: model.into(),
            workspace,
            timeout_seconds,
            turn_deadline_seconds,
            effort_level: effort_level.into(),
            workspace_config,
            data_dir,
            child: None,
            stdin: None,
            stdout_lines: None,
            thread_id: None,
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
            .ok_or_else(|| BackendError("Codex stdin closed".into()))?;
        let line = serde_json::to_string(msg)
            .map_err(|e| BackendError(format!("Codex serialize error: {e}")))?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| BackendError(format!("Codex write failed: {e}")))?;
        stdin
            .flush()
            .await
            .map_err(|e| BackendError(format!("Codex flush failed: {e}")))?;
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
                return Err(BackendError("Codex handshake timed out".into()));
            }
            let lines = self
                .stdout_lines
                .as_mut()
                .ok_or_else(|| BackendError("Codex stdout closed".into()))?;
            let line = tokio::time::timeout(deadline - now, lines.next_line())
                .await
                .map_err(|_| BackendError("Codex handshake timed out".into()))?
                .map_err(|e| BackendError(format!("Codex stdout error: {e}")))?
                .ok_or_else(|| BackendError("Codex process exited during handshake".into()))?;
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if val.get("id").and_then(Value::as_i64) == Some(expected_id) {
                if let Some(err) = val.get("error") {
                    return Err(BackendError(format!("Codex RPC error: {err}")));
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
        let binary = resolve_backend_command("codex", true)
            .map_err(|e| BackendError(format!("Codex CLI not found: {e}")))?;
        let mut args = vec![binary];
        if !self.effort_level.is_empty() {
            args.push("-c".into());
            args.push(format!("model_reasoning_effort={}", self.effort_level));
        }
        args.push("app-server".into());

        let mut base_env: BTreeMap<String, String> = std::env::vars().collect();
        if let Some(ref wc) = self.workspace_config {
            for (k, v) in &wc.env {
                base_env.insert(k.clone(), v.clone());
            }
        }
        base_env.insert("CODEX_MODEL".into(), self.model.clone());
        base_env.insert("CODEX_PROVIDER".into(), "openai".into());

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
                    "CODEX_HOME",
                    "OPENAI_API_KEY",
                    "OPENAI_BASE_URL",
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
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| BackendError(format!("Codex startup failed: {e}")))?;
        self.stdin = child.stdin.take();
        self.stdout_lines = child.stdout.take().map(|s| BufReader::new(s).lines());
        self.child = Some(child);
        self.session_started_at = Some(Instant::now());
        self.last_os_user = os_user.map(str::to_string);

        // 1. initialize
        let init_id = self.alloc_id();
        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "clientInfo": { "name": "spear", "version": env!("CARGO_PKG_VERSION") },
                "capabilities": {
                    "optOutNotificationMethods": [
                        "remoteControl/status/changed",
                        "mcpServer/startupStatus/updated",
                        "thread/started",
                        "thread/tokenUsage/updated"
                    ]
                }
            }
        }))
        .await?;
        let _ = self
            .read_rpc_response(init_id, Duration::from_secs(30))
            .await?;

        // 2. initialized notification
        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "method": "initialized",
            "params": {}
        }))
        .await?;

        // 3. thread/start
        let thread_rpc_id = self.alloc_id();
        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": thread_rpc_id,
            "method": "thread/start",
            "params": {
                "cwd": self.workspace.to_string_lossy(),
                "approvalPolicy": "never",
                "sandbox": "danger-full-access",
                "config": {
                    "project_doc_max_bytes": 0,
                    "project_doc_fallback_filenames": []
                },
                "model": self.model
            }
        }))
        .await?;
        let thread_res = self
            .read_rpc_response(thread_rpc_id, Duration::from_secs(30))
            .await?;
        let tid = thread_res
            .pointer("/thread/id")
            .and_then(Value::as_str)
            .ok_or_else(|| BackendError("Codex thread/start did not return thread.id".into()))?;
        self.thread_id = Some(tid.to_string());
        Ok(secrets)
    }

    fn materialize_turn_images(
        &self,
        prompt: &PromptInput,
        principal_key: &str,
    ) -> Result<(Vec<Value>, Vec<PathBuf>), BackendError> {
        let mut staged_paths = Vec::new();
        let mut inputs = Vec::new();
        match prompt {
            PromptInput::Text(t) => {
                inputs.push(serde_json::json!({ "type": "text", "text": t }));
            }
            PromptInput::Blocks(blocks) => {
                for (idx, block) in blocks.iter().enumerate() {
                    let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                    if btype == "text" {
                        if let Some(t) = block.get("text").and_then(Value::as_str) {
                            inputs.push(serde_json::json!({ "type": "text", "text": t }));
                        }
                    } else if btype == "image"
                        && let Some(data) = block.pointer("/source/data").and_then(Value::as_str)
                    {
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(data)
                            .map_err(|e| BackendError(format!("invalid image base64: {e}")))?;
                        let dir = self
                            .data_dir
                            .join("files/codex_turn_images")
                            .join(principal_key);
                        let _ = std::fs::create_dir_all(&dir);
                        let path =
                            dir.join(format!("img_{}_{}.png", uuid::Uuid::new_v4().simple(), idx));
                        std::fs::write(&path, bytes)
                            .map_err(|e| BackendError(format!("write codex image failed: {e}")))?;
                        inputs.push(serde_json::json!({
                            "type": "localImage",
                            "path": path.to_string_lossy(),
                        }));
                        staged_paths.push(path);
                    }
                }
            }
        }
        Ok((inputs, staged_paths))
    }
}

#[async_trait]
impl AgentBackend for CodexBackend {
    fn backend_name(&self) -> &'static str {
        "codex"
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn provider(&self) -> &str {
        "openai"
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
        self.thread_id.clone()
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
        let principal_key = identity
            .and_then(|i| i.principal_id.as_deref())
            .unwrap_or("default");
        let (input_items, staged_paths) = self.materialize_turn_images(&prompt, principal_key)?;

        let thread_id = self
            .thread_id
            .clone()
            .ok_or_else(|| BackendError("Codex thread missing".into()))?;
        let turn_rpc_id = self.alloc_id();
        self.send_rpc(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": turn_rpc_id,
            "method": "turn/start",
            "params": {
                "threadId": thread_id,
                "input": input_items,
                "model": self.model
            }
        }))
        .await?;

        let read_timeout = Duration::from_secs(self.timeout_seconds.saturating_mul(3).max(30));
        let deadline = started + Duration::from_secs(self.turn_deadline_seconds);
        let mut committed_text = String::new();
        let mut current_item_text = String::new();
        let mut current_phase: Option<String> = None;
        let mut commentary_fallback = String::new();

        let res = loop {
            let now = Instant::now();
            if now >= deadline {
                self.force_kill();
                break AgentResponse::err(
                    "Codex turn deadline exceeded",
                    self.thread_id.clone(),
                    started.elapsed().as_millis() as u64,
                );
            }
            let wait = read_timeout.min(deadline - now);
            let lines = self
                .stdout_lines
                .as_mut()
                .ok_or_else(|| BackendError("Codex stdout missing".into()))?;
            let line = match tokio::time::timeout(wait, lines.next_line()).await {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) => {
                    self.force_kill();
                    break AgentResponse::err(
                        "Codex process died unexpectedly",
                        self.thread_id.clone(),
                        started.elapsed().as_millis() as u64,
                    );
                }
                Ok(Err(e)) => {
                    self.force_kill();
                    break AgentResponse::err(
                        format!("Codex stdout error: {e}"),
                        self.thread_id.clone(),
                        started.elapsed().as_millis() as u64,
                    );
                }
                Err(_) => {
                    self.force_kill();
                    break AgentResponse::err(
                        "Codex read timed out",
                        self.thread_id.clone(),
                        started.elapsed().as_millis() as u64,
                    );
                }
            };

            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if msg.get("id").and_then(Value::as_i64) == Some(turn_rpc_id) {
                if let Some(err) = msg.get("error") {
                    break AgentResponse::err(
                        format!("Codex turn/start error: {err}"),
                        self.thread_id.clone(),
                        started.elapsed().as_millis() as u64,
                    );
                }
                continue;
            }
            let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
            let params = msg.get("params").cloned().unwrap_or(Value::Null);
            match method {
                "item/started" => {
                    if let Some(item) = params.get("item") {
                        let itype = item.get("type").and_then(Value::as_str).unwrap_or("");
                        if itype == "agentMessage" {
                            current_item_text.clear();
                            current_phase = item
                                .get("phase")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                        } else if itype != "reasoning" {
                            let item_id = item
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let entry = TraceEntry {
                                kind: TraceKind::ToolCall,
                                tool_use_id: item_id,
                                summary: format!("Codex {itype}"),
                                detail: serde_json::to_string_pretty(item).unwrap_or_default(),
                                tool_name: itype.to_string(),
                                is_diff: itype == "fileChange",
                                is_error: false,
                            }
                            .truncated(&secrets);
                            let _ = tx.send(StreamEvent::trace(entry)).await;
                        }
                    }
                }
                "item/agentMessage/delta" => {
                    if let Some(delta) = params.get("delta").and_then(Value::as_str) {
                        current_item_text.push_str(delta);
                        if current_phase.as_deref() != Some("commentary") {
                            let preview = if committed_text.is_empty() {
                                current_item_text.clone()
                            } else {
                                format!("{committed_text}\n\n{current_item_text}")
                            };
                            let _ = tx.send(StreamEvent::text(preview)).await;
                        }
                    }
                }
                "item/completed" => {
                    if let Some(item) = params.get("item") {
                        let itype = item.get("type").and_then(Value::as_str).unwrap_or("");
                        if itype == "agentMessage" {
                            let text = item
                                .get("text")
                                .and_then(Value::as_str)
                                .unwrap_or(&current_item_text)
                                .to_string();
                            if current_phase.as_deref() == Some("commentary") {
                                if !text.is_empty() {
                                    commentary_fallback = text;
                                }
                            } else if !text.is_empty() {
                                if !committed_text.is_empty() {
                                    committed_text.push_str("\n\n");
                                }
                                committed_text.push_str(&text);
                                let _ = tx.send(StreamEvent::text(committed_text.clone())).await;
                            }
                            current_item_text.clear();
                            current_phase = None;
                        } else if itype != "reasoning" {
                            let item_id = item
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let status = item.get("status").and_then(Value::as_str).unwrap_or("");
                            let is_error = status == "failed" || status == "declined";
                            let entry = TraceEntry {
                                kind: TraceKind::ToolResult,
                                tool_use_id: item_id,
                                summary: format!("Codex {itype}: {status}"),
                                detail: serde_json::to_string_pretty(item).unwrap_or_default(),
                                tool_name: itype.to_string(),
                                is_diff: itype == "fileChange",
                                is_error,
                            }
                            .truncated(&secrets);
                            let _ = tx.send(StreamEvent::trace(entry)).await;
                        }
                    }
                }
                "turn/completed" => {
                    let status = params
                        .pointer("/turn/status")
                        .and_then(Value::as_str)
                        .unwrap_or("completed");
                    let duration_ms = started.elapsed().as_millis() as u64;
                    if status == "completed" {
                        let final_text = if committed_text.is_empty() {
                            commentary_fallback
                        } else {
                            committed_text
                        };
                        break AgentResponse::ok(final_text, self.thread_id.clone(), duration_ms);
                    } else {
                        let err = params
                            .pointer("/turn/error/message")
                            .and_then(Value::as_str)
                            .unwrap_or(status)
                            .to_string();
                        break AgentResponse::err(err, self.thread_id.clone(), duration_ms);
                    }
                }
                "error" => {
                    let msg_str = params
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("Codex error")
                        .to_string();
                    break AgentResponse::err(
                        msg_str,
                        self.thread_id.clone(),
                        started.elapsed().as_millis() as u64,
                    );
                }
                _ => {}
            }
        };

        for p in staged_paths {
            let _ = std::fs::remove_file(p);
        }
        let _ = tx.send(StreamEvent::done(res)).await;
        Ok(())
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
        self.thread_id = None;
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
        self.thread_id = None;
        self.session_started_at = None;
    }
}
