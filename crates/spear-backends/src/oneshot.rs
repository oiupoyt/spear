//! Bounded one-shot LLM reasoners across all 5 backends (Claude, Codex, Goose, OpenCode, Pi).

use crate::acp::{concat_opencode_text, goose_model_id, goose_provider_id};
use async_trait::async_trait;
use serde_json::Value;
use spear_core::backend_registry::resolve_backend_command;
use spear_core::config::provider_key_var;
use spear_core::prompt_utils::make_boundary;
use spear_core::subprocess_identity::wrap_command_for_target_user;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct OneShotError(pub String);

#[derive(Debug, Clone)]
pub struct OneShotRequest {
    pub prompt: String,
    pub system_prompt: Option<String>,
    pub model: Option<String>,
    pub json_schema: Option<Value>,
    pub timeout: Duration,
    pub os_user: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OneShotResponse {
    pub text: String,
    pub structured_output: Option<Value>,
}

#[async_trait]
pub trait OneShotReasoner: Send + Sync {
    fn backend_name(&self) -> &'static str;
    async fn run(&self, req: OneShotRequest) -> Result<OneShotResponse, OneShotError>;
}

/// Extract a JSON object from raw model text (stripping markdown fences or surrounding prose).
pub fn parse_schema_payload(raw: &str) -> Result<Value, OneShotError> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }
    // Strip ```json ... ``` fences
    if let Some(start) = trimmed.find("```") {
        let after = &trimmed[start + 3..];
        let body = after
            .strip_prefix("json")
            .unwrap_or(after)
            .trim_start_matches(['\r', '\n']);
        if let Some(end) = body.rfind("```") {
            let candidate = body[..end].trim();
            if let Ok(v) = serde_json::from_str::<Value>(candidate) {
                return Ok(v);
            }
        }
    }
    // Try substring between first `{` and last `}`
    if let (Some(l), Some(r)) = (trimmed.find('{'), trimmed.rfind('}'))
        && l < r
        && let Ok(v) = serde_json::from_str::<Value>(&trimmed[l..=r])
    {
        return Ok(v);
    }
    Err(OneShotError(
        "OneShot response did not contain valid JSON".into(),
    ))
}

/// Sanitize a JSON schema for OpenAI Codex strict structured outputs.
pub fn sanitize_schema_for_codex(schema: &Value) -> Value {
    let mut cloned = schema.clone();
    sanitize_schema_node(&mut cloned);
    cloned
}

fn sanitize_schema_node(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    for disallowed in [
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "pattern",
    ] {
        obj.remove(disallowed);
    }
    if obj.get("type").and_then(Value::as_str) == Some("object") {
        obj.insert("additionalProperties".into(), Value::Bool(false));
        let existing_req: std::collections::BTreeSet<String> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
            let all_keys: Vec<Value> = props.keys().map(|k| Value::String(k.clone())).collect();
            for (k, v) in props.iter_mut() {
                sanitize_schema_node(v);
                if !existing_req.contains(k)
                    && let Some(pobj) = v.as_object_mut()
                    && let Some(Value::String(t)) = pobj.get("type").cloned()
                {
                    pobj.insert("type".into(), serde_json::json!([t, "null"]));
                }
            }
            obj.insert("required".into(), Value::Array(all_keys));
        }
    }
    if let Some(items) = obj.get_mut("items") {
        sanitize_schema_node(items);
    }
}

fn neutral_cwd() -> PathBuf {
    let p = std::env::temp_dir().join("spear-oneshot-cwd");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn allowlisted_env(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for k in [
        "PATH",
        "HOME",
        "LANG",
        "TERM",
        "CLAUDE_CONFIG_DIR",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "GOOGLE_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "CODEX_HOME",
    ] {
        if let Ok(v) = std::env::var(k) {
            env.insert(k.into(), v);
        }
    }
    for (k, v) in extra {
        env.insert((*k).into(), (*v).into());
    }
    env
}

pub struct ClaudeOneShotReasoner;

#[async_trait]
impl OneShotReasoner for ClaudeOneShotReasoner {
    fn backend_name(&self) -> &'static str {
        "claude"
    }

    async fn run(&self, req: OneShotRequest) -> Result<OneShotResponse, OneShotError> {
        let bin = resolve_backend_command("claude", true)
            .map_err(|e| OneShotError(format!("claude binary error: {e}")))?;
        let mut args = vec![bin, "--print".into()];
        if let Some(ref m) = req.model {
            args.push("--model".into());
            args.push(m.clone());
        }
        if let Some(ref schema) = req.json_schema {
            args.push("--output-format".into());
            args.push("json".into());
            args.push("--json-schema".into());
            args.push(schema.to_string());
        }
        if let Some(ref sys) = req.system_prompt {
            args.push("--system-prompt".into());
            args.push(sys.clone());
        }
        args.extend([
            "--permission-mode".into(),
            "bypassPermissions".into(),
            "--tools".into(),
            "".into(),
            "--no-session-persistence".into(),
        ]);

        let cwd = neutral_cwd();
        let final_cmd = match req.os_user.as_deref() {
            Some(u) => wrap_command_for_target_user(
                &args,
                u,
                &cwd,
                &[
                    "PATH",
                    "HOME",
                    "CLAUDE_CONFIG_DIR",
                    "ANTHROPIC_API_KEY",
                    "ANTHROPIC_BASE_URL",
                ],
            ),
            None => args,
        };
        let env = allowlisted_env(&[]);
        let mut cmd = Command::new(&final_cmd[0]);
        cmd.args(&final_cmd[1..])
            .env_clear()
            .envs(&env)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| OneShotError(format!("claude oneshot spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(req.prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let out = tokio::time::timeout(req.timeout, child.wait_with_output())
            .await
            .map_err(|_| OneShotError("claude oneshot timed out".into()))?
            .map_err(|e| OneShotError(format!("claude oneshot failed: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(OneShotError(format!(
                "claude oneshot exited {}: {err}",
                out.status
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if req.json_schema.is_some() {
            if let Ok(env_val) = serde_json::from_str::<Value>(&stdout) {
                if let Some(so) = env_val.get("structured_output").cloned() {
                    return Ok(OneShotResponse {
                        text: so.to_string(),
                        structured_output: Some(so),
                    });
                }
                if let Some(res_text) = env_val.get("result").and_then(Value::as_str) {
                    let parsed = parse_schema_payload(res_text)?;
                    return Ok(OneShotResponse {
                        text: res_text.to_string(),
                        structured_output: Some(parsed),
                    });
                }
            }
            let parsed = parse_schema_payload(&stdout)?;
            Ok(OneShotResponse {
                text: stdout,
                structured_output: Some(parsed),
            })
        } else {
            Ok(OneShotResponse {
                text: stdout,
                structured_output: None,
            })
        }
    }
}

pub struct CodexOneShotReasoner;

#[async_trait]
impl OneShotReasoner for CodexOneShotReasoner {
    fn backend_name(&self) -> &'static str {
        "codex"
    }

    async fn run(&self, req: OneShotRequest) -> Result<OneShotResponse, OneShotError> {
        let bin = resolve_backend_command("codex", true)
            .map_err(|e| OneShotError(format!("codex binary error: {e}")))?;
        let cwd = neutral_cwd();
        let mut schema_file = None;
        let mut args = vec![
            bin,
            "--config".into(),
            "approval_policy=\"never\"".into(),
            "--config".into(),
            "web_search=\"disabled\"".into(),
            "--config".into(),
            "mcp_servers={}".into(),
            "exec".into(),
            "--json".into(),
            "--skip-git-repo-check".into(),
            "--ephemeral".into(),
            "--ignore-user-config".into(),
            "--ignore-rules".into(),
            "--strict-config".into(),
            "--cd".into(),
            cwd.to_string_lossy().into_owned(),
        ];
        if let Some(ref m) = req.model {
            args.push("--model".into());
            args.push(m.clone());
        }
        if let Some(ref schema) = req.json_schema {
            let tmp = tempfile::NamedTempFile::new()
                .map_err(|e| OneShotError(format!("schema tempfile failed: {e}")))?;
            let sanitized = sanitize_schema_for_codex(schema);
            std::fs::write(tmp.path(), sanitized.to_string())
                .map_err(|e| OneShotError(format!("write schema failed: {e}")))?;
            args.push("--output-schema".into());
            args.push(tmp.path().to_string_lossy().into_owned());
            schema_file = Some(tmp);
        }

        let prompt_body = if let Some(ref sys) = req.system_prompt {
            let (b, e) = make_boundary("SYSTEM");
            format!("{b}\n{sys}\n{e}\n\n{}", req.prompt)
        } else {
            req.prompt.clone()
        };

        let final_cmd = match req.os_user.as_deref() {
            Some(u) => wrap_command_for_target_user(
                &args,
                u,
                &cwd,
                &[
                    "PATH",
                    "HOME",
                    "CODEX_HOME",
                    "OPENAI_API_KEY",
                    "OPENAI_BASE_URL",
                ],
            ),
            None => args,
        };
        let env = allowlisted_env(&[]);
        let mut cmd = Command::new(&final_cmd[0]);
        cmd.args(&final_cmd[1..])
            .env_clear()
            .envs(&env)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| OneShotError(format!("codex oneshot spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(prompt_body.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let out = tokio::time::timeout(req.timeout, child.wait_with_output())
            .await
            .map_err(|_| OneShotError("codex oneshot timed out".into()))?
            .map_err(|e| OneShotError(format!("codex oneshot failed: {e}")))?;
        drop(schema_file);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(OneShotError(format!(
                "codex oneshot exited {}: {err}",
                out.status
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut extracted = String::new();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if v.get("type").and_then(Value::as_str) == Some("item.completed")
                && v.pointer("/item/type").and_then(Value::as_str) == Some("agent_message")
                && let Some(t) = v.pointer("/item/text").and_then(Value::as_str)
            {
                if !extracted.is_empty() {
                    extracted.push('\n');
                }
                extracted.push_str(t);
            }
        }
        if extracted.is_empty() {
            extracted = stdout.to_string();
        }
        let structured = if req.json_schema.is_some() {
            Some(parse_schema_payload(&extracted)?)
        } else {
            None
        };
        Ok(OneShotResponse {
            text: extracted,
            structured_output: structured,
        })
    }
}

pub struct GooseOneShotReasoner {
    pub provider: String,
}

#[async_trait]
impl OneShotReasoner for GooseOneShotReasoner {
    fn backend_name(&self) -> &'static str {
        "goose"
    }

    async fn run(&self, req: OneShotRequest) -> Result<OneShotResponse, OneShotError> {
        let bin = resolve_backend_command("goose", true)
            .map_err(|e| OneShotError(format!("goose binary error: {e}")))?;
        let cwd = neutral_cwd();
        let mut args = vec![bin, "run".into(), "-i".into(), "-".into()];
        if !self.provider.is_empty() {
            args.push("--provider".into());
            args.push(goose_provider_id(&self.provider).to_string());
        }
        if let Some(ref m) = req.model {
            args.push("--model".into());
            args.push(goose_model_id(m, &self.provider));
        }
        args.extend([
            "-q".into(),
            "--no-session".into(),
            "--no-profile".into(),
            "--max-turns".into(),
            "1".into(),
        ]);

        let prompt_body = if let Some(ref sys) = req.system_prompt {
            let (b, e) = make_boundary("SYSTEM");
            format!("{b}\n{sys}\n{e}\n\n{}", req.prompt)
        } else {
            req.prompt.clone()
        };
        let env = allowlisted_env(&[("CONTEXT_FILE_NAMES", "[]")]);
        let mut cmd = Command::new(&args[0]);
        cmd.args(&args[1..])
            .env_clear()
            .envs(&env)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| OneShotError(format!("goose oneshot spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(prompt_body.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let out = tokio::time::timeout(req.timeout, child.wait_with_output())
            .await
            .map_err(|_| OneShotError("goose oneshot timed out".into()))?
            .map_err(|e| OneShotError(format!("goose oneshot failed: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(OneShotError(format!(
                "goose oneshot exited {}: {err}",
                out.status
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let structured = if req.json_schema.is_some() {
            Some(parse_schema_payload(&stdout)?)
        } else {
            None
        };
        Ok(OneShotResponse {
            text: stdout,
            structured_output: structured,
        })
    }
}

pub struct OpenCodeOneShotReasoner;

#[async_trait]
impl OneShotReasoner for OpenCodeOneShotReasoner {
    fn backend_name(&self) -> &'static str {
        "opencode"
    }

    async fn run(&self, req: OneShotRequest) -> Result<OneShotResponse, OneShotError> {
        let bin = resolve_backend_command("opencode", true)
            .map_err(|e| OneShotError(format!("opencode binary error: {e}")))?;
        let cwd = neutral_cwd();
        let model = req.model.clone().unwrap_or_default();
        let env = allowlisted_env(&[
            ("OPENCODE_DISABLE_CLAUDE_CODE_PROMPT", "1"),
            ("OPENCODE_DISABLE_PROJECT_CONFIG", "1"),
            (
                "OPENCODE_CONFIG_CONTENT",
                &serde_json::json!({ "model": model }).to_string(),
            ),
        ]);
        let mut cmd = Command::new(&bin);
        cmd.arg("acp")
            .env_clear()
            .envs(&env)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| OneShotError(format!("opencode oneshot spawn failed: {e}")))?;
        let mut stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

        let prompt_text = if let Some(ref sys) = req.system_prompt {
            let (b, e) = make_boundary("SYSTEM");
            format!("{b}\n{sys}\n{e}\n\n{}", req.prompt)
        } else {
            req.prompt.clone()
        };

        async fn send_acp_line(
            stdin: &mut tokio::process::ChildStdin,
            val: Value,
        ) -> std::io::Result<()> {
            let line = format!("{val}\n");
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await
        }

        // initialize -> session/new -> session/prompt
        let _ = send_acp_line(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientInfo":{"name":"spear","version":env!("CARGO_PKG_VERSION")}}}),
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(30), lines.next_line()).await;
        let _ = send_acp_line(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":cwd.to_string_lossy(),"mcpServers":[]}}),
        )
        .await;

        let mut session_id = String::new();
        while let Ok(Ok(Some(line))) =
            tokio::time::timeout(Duration::from_secs(30), lines.next_line()).await
        {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v.get("id").and_then(Value::as_i64) == Some(2)
            {
                session_id = v
                    .pointer("/result/sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                break;
            }
        }
        if session_id.is_empty() {
            let _ = child.kill().await;
            return Err(OneShotError("opencode oneshot missing sessionId".into()));
        }

        let _ = send_acp_line(
            &mut stdin,
            serde_json::json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"session/prompt",
                "params":{"sessionId":session_id,"prompt":[{"type":"text","text":prompt_text}]}
            }),
        )
        .await;

        let mut text = String::new();
        while let Ok(Ok(Some(line))) = tokio::time::timeout(req.timeout, lines.next_line()).await {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v.get("id").and_then(Value::as_i64) == Some(3) {
                break;
            }
            if v.get("method").and_then(Value::as_str) == Some("session/update")
                && v.pointer("/params/update/sessionUpdate")
                    .and_then(Value::as_str)
                    == Some("agent_message_chunk")
                && let Some(delta) = v
                    .pointer("/params/update/content/text")
                    .and_then(Value::as_str)
            {
                text = concat_opencode_text(&text, delta);
            }
        }
        let _ = child.kill().await;
        let structured = if req.json_schema.is_some() {
            Some(parse_schema_payload(&text)?)
        } else {
            None
        };
        Ok(OneShotResponse {
            text,
            structured_output: structured,
        })
    }
}

pub struct PiOneShotReasoner {
    pub provider: String,
}

#[async_trait]
impl OneShotReasoner for PiOneShotReasoner {
    fn backend_name(&self) -> &'static str {
        "pi"
    }

    async fn run(&self, req: OneShotRequest) -> Result<OneShotResponse, OneShotError> {
        let bin = resolve_backend_command("pi", true)
            .map_err(|e| OneShotError(format!("pi binary error: {e}")))?;
        let cwd = neutral_cwd();
        let mut args = vec![
            bin,
            "--mode".into(),
            "rpc".into(),
            "--provider".into(),
            self.provider.clone(),
        ];
        if let Some(ref m) = req.model {
            args.push("--model".into());
            args.push(m.clone());
        }
        args.extend([
            "--no-session".into(),
            "--no-tools".into(),
            "--no-approve".into(),
            "--no-extensions".into(),
            "--no-skills".into(),
            "--no-prompt-templates".into(),
            "--no-context-files".into(),
        ]);
        let mut env = allowlisted_env(&[]);
        if let Some(kv) = provider_key_var(&self.provider)
            && let Ok(v) = std::env::var(kv)
        {
            env.insert(kv.into(), v);
        }
        let mut cmd = Command::new(&args[0]);
        cmd.args(&args[1..])
            .env_clear()
            .envs(&env)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| OneShotError(format!("pi oneshot spawn failed: {e}")))?;
        let mut stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

        let prompt_text = if let Some(ref sys) = req.system_prompt {
            let (b, e) = make_boundary("SYSTEM");
            format!("{b}\n{sys}\n{e}\n\n{}", req.prompt)
        } else {
            req.prompt.clone()
        };

        let _ = stdin
            .write_all(
                format!(
                    "{}\n{}\n",
                    serde_json::json!({"id":"spear-os-state","type":"get_state"}),
                    serde_json::json!({"id":"spear-os-prompt","type":"prompt","message":prompt_text})
                )
                .as_bytes(),
            )
            .await;
        let _ = stdin.flush().await;

        let mut streamed = String::new();
        let mut final_text: Option<String> = None;
        while let Ok(Ok(Some(line))) = tokio::time::timeout(req.timeout, lines.next_line()).await {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            match v.get("type").and_then(Value::as_str).unwrap_or("") {
                "message_update" => {
                    if v.pointer("/assistantMessageEvent/type")
                        .and_then(Value::as_str)
                        == Some("text_delta")
                        && let Some(d) = v
                            .pointer("/assistantMessageEvent/delta")
                            .and_then(Value::as_str)
                    {
                        streamed.push_str(d);
                    }
                }
                "message_end" => {
                    if let Some(blocks) = v.pointer("/message/content").and_then(Value::as_array) {
                        let t: Vec<&str> = blocks
                            .iter()
                            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                            .filter_map(|b| b.get("text").and_then(Value::as_str))
                            .collect();
                        if !t.is_empty() {
                            final_text = Some(t.join(""));
                        }
                    }
                }
                "agent_settled" => break,
                _ => {}
            }
        }
        let _ = child.kill().await;
        let text = final_text.unwrap_or(streamed);
        let structured = if req.json_schema.is_some() {
            Some(parse_schema_payload(&text)?)
        } else {
            None
        };
        Ok(OneShotResponse {
            text,
            structured_output: structured,
        })
    }
}

pub fn build_reasoner(
    backend: &str,
    provider: &str,
) -> Result<Box<dyn OneShotReasoner>, OneShotError> {
    match backend {
        "claude" => Ok(Box::new(ClaudeOneShotReasoner)),
        "codex" => Ok(Box::new(CodexOneShotReasoner)),
        "goose" => Ok(Box::new(GooseOneShotReasoner {
            provider: provider.to_string(),
        })),
        "opencode" => Ok(Box::new(OpenCodeOneShotReasoner)),
        "pi" => Ok(Box::new(PiOneShotReasoner {
            provider: provider.to_string(),
        })),
        other => Err(OneShotError(format!(
            "Unsupported oneshot backend: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fenced_json_and_sanitizes_codex_schema() {
        let raw = "Here is the output:\n```json\n{\"facts\":[{\"content\":\"Likes tea\"}]}\n```\n";
        let val = parse_schema_payload(raw).unwrap();
        assert_eq!(val["facts"][0]["content"], "Likes tea");

        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "note": {"type": "string"}
            },
            "required": ["name"]
        });
        let clean = sanitize_schema_for_codex(&schema);
        assert_eq!(clean["additionalProperties"], false);
        assert!(clean["properties"]["name"].get("minLength").is_none());
        assert_eq!(
            clean["properties"]["note"]["type"],
            serde_json::json!(["string", "null"])
        );
        assert_eq!(clean["required"].as_array().unwrap().len(), 2);
    }
}
