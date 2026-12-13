//! Backend-neutral agent failure classification and user-safe rendering.

use crate::config::{Config, get_user_backend_and_provider};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentFailureKind {
    AuthenticationExpired,
    AuthenticationRequired,
    QuotaExhausted,
    ModelUnavailable,
    ProviderUnavailable,
    Transient,
    BackendCrashed,
    Unknown,
}

impl AgentFailureKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthenticationExpired => "authentication_expired",
            Self::AuthenticationRequired => "authentication_required",
            Self::QuotaExhausted => "quota_exhausted",
            Self::ModelUnavailable => "model_unavailable",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::Transient => "transient",
            Self::BackendCrashed => "backend_crashed",
            Self::Unknown => "unknown",
        }
    }
}

/// Conservatively classify a native backend error string.
pub fn classify_agent_failure(error: Option<&str>) -> AgentFailureKind {
    let Some(error) = error else {
        return AgentFailureKind::Unknown;
    };
    if error.is_empty() {
        return AgentFailureKind::Unknown;
    }

    let normalized = error
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let expired_markers = [
        "authentication expired",
        "credentials expired",
        "oauth session expired",
        "refresh token expired",
        "session expired and could not be refreshed",
        "token expired",
    ];
    if expired_markers.iter().any(|m| normalized.contains(m)) {
        return AgentFailureKind::AuthenticationExpired;
    }

    let authentication_markers = [
        "auth failed",
        "authentication failed",
        "credentials not found",
        "failed to authenticate",
        "login required",
        "missing credentials",
        "no credentials configured",
        "not authenticated",
        "not logged in",
        "please log in",
    ];
    if authentication_markers
        .iter()
        .any(|m| normalized.contains(m))
    {
        return AgentFailureKind::AuthenticationRequired;
    }

    let quota_markers = [
        "billing hard limit",
        "credits exhausted",
        "insufficient_quota",
        "no credits remaining",
        "quota exceeded",
        "usage limit reached",
    ];
    if quota_markers.iter().any(|m| normalized.contains(m)) {
        return AgentFailureKind::QuotaExhausted;
    }

    let model_markers = [
        "model is not supported",
        "model not found",
        "model not supported",
        "unknown model",
        "unsupported model",
    ];
    if model_markers.iter().any(|m| normalized.contains(m)) {
        return AgentFailureKind::ModelUnavailable;
    }

    let provider_markers = [
        "failed to connect to provider",
        "provider is unavailable",
        "provider unavailable",
    ];
    if provider_markers.iter().any(|m| normalized.contains(m)) {
        return AgentFailureKind::ProviderUnavailable;
    }

    let transient_markers = [
        "rate limit exceeded",
        "service temporarily unavailable",
        "service unavailable",
        "temporarily unavailable",
    ];
    if transient_markers.iter().any(|m| normalized.contains(m)) {
        return AgentFailureKind::Transient;
    }

    let crashed_markers = [
        "cli not found",
        "process died",
        "process ended unexpectedly",
        "process exited during handshake",
        "startup failed",
    ];
    if crashed_markers.iter().any(|m| normalized.contains(m)) {
        return AgentFailureKind::BackendCrashed;
    }

    AgentFailureKind::Unknown
}

fn backend_display_name(backend: &str) -> &str {
    match backend {
        "claude" => "Claude Code",
        "codex" => "Codex",
        "goose" => "Goose",
        "opencode" => "OpenCode",
        "pi" => "Pi",
        "" => "Agent backend",
        other => other,
    }
}

fn agent_route_display(backend: &str, provider: &str) -> String {
    let backend_label = backend_display_name(backend);
    let provider_label = provider.trim();
    if provider_label.is_empty()
        || (backend == "claude" && provider_label == "anthropic")
        || (backend == "codex" && provider_label == "openai")
    {
        backend_label.to_string()
    } else {
        format!("{backend_label} ({provider_label})")
    }
}

fn authentication_recovery(
    backend: &str,
    provider: &str,
    os_user: Option<&str>,
    config: &Config,
    failure_kind: AgentFailureKind,
) -> String {
    let account = match os_user {
        Some(u) if !u.is_empty() => format!("OS user {u}"),
        _ => "the Spear service account".to_string(),
    };
    match backend {
        "codex" => {
            if config.codex_auth_mode == "api_key" {
                "Ask the Spear operator to refresh the OpenAI API credentials configured for Codex, then retry.".into()
            } else {
                format!("Run `codex login` as {account} on the Spear host, then retry.")
            }
        }
        "opencode" => {
            format!("Run `opencode auth login` as {account} on the Spear host, then retry.")
        }
        "pi" => {
            format!("Open `pi` as {account} on the Spear host, use `/login`, then retry.")
        }
        "claude" => {
            if failure_kind == AgentFailureKind::AuthenticationExpired {
                format!(
                    "Open Claude Code as {account} on the Spear host and sign in again, then retry."
                )
            } else {
                format!(
                    "Refresh the Claude Code credentials for {account} on the Spear host, then retry."
                )
            }
        }
        _ => {
            let provider_detail = if provider.is_empty() {
                String::new()
            } else {
                format!(" for provider {provider}")
            };
            format!(
                "Ask the Spear operator to refresh the credentials{provider_detail} used by Goose, then retry."
            )
        }
    }
}

pub fn render_agent_failure(
    failure_kind: Option<AgentFailureKind>,
    error: Option<&str>,
    config: &Config,
    chat_id: i64,
    runtime_route: Option<(&str, &str, Option<&str>)>,
) -> String {
    let detail = error.unwrap_or("no error detail provided");
    let kind = failure_kind.unwrap_or(AgentFailureKind::Unknown);
    if kind == AgentFailureKind::Unknown {
        return format!("Error: {detail}");
    }

    let (backend, provider, os_user_owned): (String, String, Option<String>) = match runtime_route {
        Some((b, p, u)) => (b.to_string(), p.to_string(), u.map(str::to_string)),
        None => {
            let user_cfg = config.get_user_config(chat_id);
            let (b, p) = get_user_backend_and_provider(user_cfg, config);
            let u = user_cfg.and_then(|u| u.os_user.clone());
            (b, p, u)
        }
    };
    let route = agent_route_display(&backend, &provider);

    match kind {
        AgentFailureKind::AuthenticationExpired | AgentFailureKind::AuthenticationRequired => {
            let state = if kind == AgentFailureKind::AuthenticationExpired {
                "has expired"
            } else {
                "is required"
            };
            let recovery = authentication_recovery(
                &backend,
                &provider,
                os_user_owned.as_deref(),
                config,
                kind,
            );
            format!(
                "Error: Authentication for {route} {state}. Spear did not complete this request.\n\n{recovery}"
            )
        }
        AgentFailureKind::QuotaExhausted => format!(
            "Error: {route} reported that its credits or usage allowance are exhausted. \
Spear did not complete this request. Try again after the allowance resets, or ask the Spear operator \
to select another configured backend/provider."
        ),
        AgentFailureKind::ModelUnavailable => format!(
            "Error: The configured model is unavailable through {route}. Spear did not complete this request. \
Choose another model with /model, or ask the Spear operator to update the configured route."
        ),
        AgentFailureKind::ProviderUnavailable => format!(
            "Error: {route} is currently unavailable. Spear did not complete this request. \
Retry later, or ask the Spear operator to select another configured backend/provider."
        ),
        AgentFailureKind::Transient => format!(
            "Error: {route} reported a temporary failure. Spear did not complete this request. Please retry later."
        ),
        AgentFailureKind::BackendCrashed => format!(
            "Error: {route} stopped unexpectedly. Spear did not complete this request. \
Retry once; if it happens again, ask the Spear operator to check the service logs."
        ),
        AgentFailureKind::Unknown => format!("Error: {detail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_errors() {
        assert_eq!(
            classify_agent_failure(Some("startup failed: OAuth session expired")),
            AgentFailureKind::AuthenticationExpired
        );
        assert_eq!(
            classify_agent_failure(Some("insufficient_quota")),
            AgentFailureKind::QuotaExhausted
        );
        assert_eq!(
            classify_agent_failure(Some("something random")),
            AgentFailureKind::Unknown
        );
    }
}
