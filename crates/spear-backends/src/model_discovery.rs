//! Model catalogue discovery across all 5 backends + refresh_models helper.

use crate::acp::goose_provider_id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spear_core::backend_registry::resolve_backend_command;
use spear_core::config::{CLAUDE_MODELS, CODEX_MODELS, provider_models};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct DiscoveryError(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredModel {
    pub model_id: String,
    pub display_label: String,
    pub capabilities: Value,
}

pub async fn discover_models(
    backend: &str,
    provider: &str,
    timeout: Duration,
) -> Result<Vec<DiscoveredModel>, DiscoveryError> {
    match backend {
        "claude" => discover_claude_models(timeout).await,
        "codex" => discover_codex_models(timeout).await,
        "goose" => discover_goose_models(provider, timeout).await,
        "opencode" => discover_opencode_models(provider, timeout).await,
        "pi" => discover_pi_models(provider, timeout).await,
        other => Err(DiscoveryError(format!("Unsupported backend: {other}"))),
    }
}

pub fn curated_models(backend: &str, provider: &str) -> Vec<DiscoveredModel> {
    let slice: &[(&str, &str)] = match backend {
        "claude" => CLAUDE_MODELS,
        "codex" => CODEX_MODELS,
        _ => provider_models(provider).unwrap_or(&[]),
    };
    slice
        .iter()
        .map(|(id, label)| DiscoveredModel {
            model_id: (*id).to_string(),
            display_label: (*label).to_string(),
            capabilities: serde_json::json!({}),
        })
        .collect()
}

async fn discover_claude_models(timeout: Duration) -> Result<Vec<DiscoveredModel>, DiscoveryError> {
    let api_key = std::env::var("ANTHROPIC_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DiscoveryError("Claude live model discovery requires ANTHROPIC_API_KEY".into())
        })?;
    let base = std::env::var("ANTHROPIC_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.anthropic.com".into());
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|e| DiscoveryError(e.to_string()))?;

    let mut models = Vec::new();
    let mut after_id: Option<String> = None;
    for _ in 0..20 {
        let mut url = format!("{}/v1/models?limit=1000", base.trim_end_matches('/'));
        if let Some(ref cursor) = after_id {
            url.push_str(&format!("&after_id={cursor}"));
        }
        let resp = client
            .get(&url)
            .header("x-api-key", &api_key)
            .header("anthropic-version", "2023-06-01")
            .send()
            .await
            .map_err(|e| DiscoveryError(format!("Claude /v1/models failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(DiscoveryError(format!(
                "Claude /v1/models returned {}",
                resp.status()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| DiscoveryError(e.to_string()))?;
        if let Some(data) = body.get("data").and_then(Value::as_array) {
            for item in data {
                if let Some(id) = item.get("id").and_then(Value::as_str) {
                    let label = item
                        .get("display_name")
                        .and_then(Value::as_str)
                        .unwrap_or(id);
                    models.push(DiscoveredModel {
                        model_id: id.to_string(),
                        display_label: label.to_string(),
                        capabilities: serde_json::json!({}),
                    });
                }
            }
        }
        if body.get("has_more").and_then(Value::as_bool) != Some(true) {
            break;
        }
        after_id = body
            .get("last_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        if after_id.is_none() {
            break;
        }
    }
    Ok(models)
}

async fn discover_codex_models(timeout: Duration) -> Result<Vec<DiscoveredModel>, DiscoveryError> {
    let bin = resolve_backend_command("codex", false)
        .map_err(|e| DiscoveryError(format!("codex not available: {e}")))?;
    let mut child = Command::new(bin)
        .arg("app-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| DiscoveryError(e.to_string()))?;
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let init = serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"clientInfo":{"name":"spear","version":env!("CARGO_PKG_VERSION")}}
    });
    let _ = stdin.write_all(format!("{init}\n").as_bytes()).await;
    let _ = stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}\n")
        .await;
    let list_req = serde_json::json!({
        "jsonrpc":"2.0","id":2,"method":"model/list",
        "params":{"limit":100,"includeHidden":false}
    });
    let _ = stdin.write_all(format!("{list_req}\n").as_bytes()).await;
    let _ = stdin.flush().await;

    let mut out = Vec::new();
    while let Ok(Ok(Some(line))) = tokio::time::timeout(timeout, lines.next_line()).await {
        if let Ok(v) = serde_json::from_str::<Value>(&line)
            && v.get("id").and_then(Value::as_i64) == Some(2)
        {
            if let Some(items) = v.pointer("/result/data").and_then(Value::as_array) {
                for item in items {
                    if let Some(id) = item.get("id").and_then(Value::as_str) {
                        let label = item
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or(id);
                        out.push(DiscoveredModel {
                            model_id: id.to_string(),
                            display_label: label.to_string(),
                            capabilities: item.clone(),
                        });
                    }
                }
            }
            break;
        }
    }
    let _ = child.kill().await;
    Ok(out)
}

async fn discover_goose_models(
    provider: &str,
    timeout: Duration,
) -> Result<Vec<DiscoveredModel>, DiscoveryError> {
    let bin = resolve_backend_command("goose", false)
        .map_err(|e| DiscoveryError(format!("goose not available: {e}")))?;
    let mut child = Command::new(bin)
        .arg("acp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| DiscoveryError(e.to_string()))?;
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let _ = stdin
        .write_all(
            format!(
                "{}\n{}\n",
                serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"v1","clientInfo":{"name":"spear","version":env!("CARGO_PKG_VERSION")}}}),
                serde_json::json!({"jsonrpc":"2.0","id":2,"method":"_goose/unstable/providers/supported-models/list","params":{"providerId":goose_provider_id(provider)}})
            )
            .as_bytes(),
        )
        .await;
    let _ = stdin.flush().await;

    let mut out = Vec::new();
    while let Ok(Ok(Some(line))) = tokio::time::timeout(timeout, lines.next_line()).await {
        if let Ok(v) = serde_json::from_str::<Value>(&line)
            && v.get("id").and_then(Value::as_i64) == Some(2)
        {
            if let Some(models) = v.pointer("/result/models").and_then(Value::as_array) {
                for m in models {
                    if let Some(id) = m.as_str() {
                        out.push(DiscoveredModel {
                            model_id: id.to_string(),
                            display_label: id.to_string(),
                            capabilities: serde_json::json!({}),
                        });
                    } else if let Some(id) = m.get("id").and_then(Value::as_str) {
                        out.push(DiscoveredModel {
                            model_id: id.to_string(),
                            display_label: id.to_string(),
                            capabilities: m.clone(),
                        });
                    }
                }
            }
            break;
        }
    }
    let _ = child.kill().await;
    Ok(out)
}

async fn discover_opencode_models(
    provider: &str,
    timeout: Duration,
) -> Result<Vec<DiscoveredModel>, DiscoveryError> {
    let bin = resolve_backend_command("opencode", false)
        .map_err(|e| DiscoveryError(format!("opencode not available: {e}")))?;
    let mut cmd = Command::new(bin);
    cmd.arg("models");
    if !provider.is_empty() {
        cmd.arg(provider);
    }
    cmd.arg("--refresh");
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| DiscoveryError("opencode models timed out".into()))?
        .map_err(|e| DiscoveryError(e.to_string()))?;
    if !out.status.success() {
        return Err(DiscoveryError(format!(
            "opencode models exited {}",
            out.status
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut models = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains('/') && !trimmed.contains(' ') {
            models.push(DiscoveredModel {
                model_id: trimmed.to_string(),
                display_label: trimmed.to_string(),
                capabilities: serde_json::json!({}),
            });
        }
    }
    Ok(models)
}

async fn discover_pi_models(
    _provider: &str,
    timeout: Duration,
) -> Result<Vec<DiscoveredModel>, DiscoveryError> {
    let bin = resolve_backend_command("pi", false)
        .map_err(|e| DiscoveryError(format!("pi not available: {e}")))?;
    let mut child = Command::new(bin)
        .args(["--mode", "rpc", "--no-tools", "--no-themes"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| DiscoveryError(e.to_string()))?;
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let _ = stdin
        .write_all(b"{\"id\":\"spear-model-discovery\",\"type\":\"get_available_models\"}\n")
        .await;
    let _ = stdin.flush().await;

    let mut out = Vec::new();
    while let Ok(Ok(Some(line))) = tokio::time::timeout(timeout, lines.next_line()).await {
        if let Ok(v) = serde_json::from_str::<Value>(&line)
            && v.get("id").and_then(Value::as_str) == Some("spear-model-discovery")
        {
            if let Some(models) = v.pointer("/data/models").and_then(Value::as_array) {
                for m in models {
                    let prov = m.get("provider").and_then(Value::as_str).unwrap_or("");
                    let id = m.get("id").and_then(Value::as_str).unwrap_or("");
                    if !id.is_empty() {
                        let full = if prov.is_empty() || id.starts_with(&format!("{prov}/")) {
                            id.to_string()
                        } else {
                            format!("{prov}/{id}")
                        };
                        out.push(DiscoveredModel {
                            model_id: full.clone(),
                            display_label: full,
                            capabilities: m.clone(),
                        });
                    }
                }
            }
            break;
        }
    }
    let _ = child.kill().await;
    Ok(out)
}

/// CLI helper mirroring `python -m kai.refresh_models`.
pub async fn run_refresh_models(write_snippet: bool) -> Result<String, DiscoveryError> {
    let mut lines = Vec::new();
    let mut discovered_by_provider: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Ok(models) = discover_claude_models(Duration::from_secs(15)).await {
        discovered_by_provider.insert(
            "anthropic".into(),
            models.into_iter().map(|m| m.model_id).collect(),
        );
    }
    if let Ok(models) = discover_codex_models(Duration::from_secs(15)).await {
        discovered_by_provider.insert(
            "codex".into(),
            models.into_iter().map(|m| m.model_id).collect(),
        );
    }
    if write_snippet {
        lines.push("// Refreshed provider models:".to_string());
    }
    for (prov, list) in discovered_by_provider {
        lines.push(format!("{prov}: {} model(s)", list.len()));
        for id in list.iter().take(20) {
            lines.push(format!("  - {id}"));
        }
    }
    if lines.is_empty() {
        lines.push("No live model catalogues reachable (check API keys / installed CLIs).".into());
    }
    Ok(lines.join("\n"))
}
