//! GitHub API client for webhook management and gh CLI environment scoping.

use reqwest::Client;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use thiserror::Error;
use tracing::info;

pub const GITHUB_API_BASE: &str = "https://api.github.com";

pub const WEBHOOK_EVENTS: &[&str] = &[
    "push",
    "pull_request",
    "issues",
    "issue_comment",
    "pull_request_review",
];

#[derive(Debug, Error)]
#[error("GitHub API error (status {status}): {message}")]
pub struct GitHubAPIError {
    pub status: u16,
    pub message: String,
}

impl GitHubAPIError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

pub fn github_cli_env(github_token: Option<&str>) -> Option<BTreeMap<String, String>> {
    let token = github_token.map(str::trim).unwrap_or("");
    if token.is_empty() {
        return None;
    }
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    env.insert("GH_TOKEN".into(), token.into());
    env.insert("GITHUB_TOKEN".into(), token.into());
    Some(env)
}

fn client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("spear-agent")
        .build()
        .expect("reqwest client")
}

pub async fn check_webhook_exists(
    owner: &str,
    repo: &str,
    token: &str,
    target_url: &str,
) -> Result<(bool, Option<i64>), GitHubAPIError> {
    let url = format!("{GITHUB_API_BASE}/repos/{owner}/{repo}/hooks");
    let target_lower = target_url.to_ascii_lowercase();
    let http = client();

    let mut page = 1u32;
    loop {
        let resp = http
            .get(&url)
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .query(&[("per_page", "100"), ("page", &page.to_string())])
            .send()
            .await
            .map_err(|e| GitHubAPIError::new(0, format!("Network error checking hooks: {e}")))?;
        let status = resp.status().as_u16();
        if status != 200 {
            let text = resp.text().await.unwrap_or_default();
            return Err(GitHubAPIError::new(
                status,
                format!("Failed to list hooks: {text}"),
            ));
        }
        let hooks: Vec<Value> = resp
            .json()
            .await
            .map_err(|e| GitHubAPIError::new(0, format!("Invalid JSON hooks payload: {e}")))?;
        if hooks.is_empty() {
            return Ok((false, None));
        }
        for hook in &hooks {
            let hook_url = hook
                .pointer("/config/url")
                .and_then(Value::as_str)
                .unwrap_or("");
            if hook_url.to_ascii_lowercase() == target_lower {
                return Ok((true, hook.get("id").and_then(Value::as_i64)));
            }
        }
        if hooks.len() < 100 {
            return Ok((false, None));
        }
        page += 1;
    }
}

pub async fn register_webhook(
    owner: &str,
    repo: &str,
    token: &str,
    webhook_url: &str,
    webhook_secret: &str,
) -> Result<i64, GitHubAPIError> {
    let url = format!("{GITHUB_API_BASE}/repos/{owner}/{repo}/hooks");
    let payload = json!({
        "name": "web",
        "active": true,
        "events": WEBHOOK_EVENTS,
        "config": {
            "url": webhook_url,
            "content_type": "json",
            "secret": webhook_secret,
        }
    });
    let http = client();
    let resp = http
        .post(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .json(&payload)
        .send()
        .await
        .map_err(|e| GitHubAPIError::new(0, format!("Network error registering hook: {e}")))?;

    let status = resp.status().as_u16();
    if status == 201 {
        let body: Value = resp
            .json()
            .await
            .map_err(|e| GitHubAPIError::new(0, format!("Invalid hook create JSON: {e}")))?;
        return body
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| GitHubAPIError::new(201, "Missing id in GitHub hook create response"));
    }
    if status == 422 {
        info!("Webhook already exists on {owner}/{repo} (422 from GitHub)");
        let (exists, hook_id) = check_webhook_exists(owner, repo, token, webhook_url).await?;
        if exists && let Some(id) = hook_id {
            return Ok(id);
        }
        let text = resp.text().await.unwrap_or_default();
        return Err(GitHubAPIError::new(
            422,
            format!("Webhook exists but could not find ID: {text}"),
        ));
    }
    let text = resp.text().await.unwrap_or_default();
    Err(GitHubAPIError::new(
        status,
        format!("Failed to create hook: {text}"),
    ))
}

pub async fn deregister_webhook(
    owner: &str,
    repo: &str,
    hook_id: i64,
    token: &str,
) -> Result<(), GitHubAPIError> {
    let url = format!("{GITHUB_API_BASE}/repos/{owner}/{repo}/hooks/{hook_id}");
    let http = client();
    let resp = http
        .delete(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| GitHubAPIError::new(0, format!("Network error deleting hook: {e}")))?;
    let status = resp.status().as_u16();
    if status == 204 || status == 404 {
        return Ok(());
    }
    let text = resp.text().await.unwrap_or_default();
    Err(GitHubAPIError::new(
        status,
        format!("Failed to delete hook: {text}"),
    ))
}
