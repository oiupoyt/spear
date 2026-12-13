//! Application configuration loaded from environment variables and YAML configs.

use crate::backend_registry::{
    backend_registry_is_authoritative, load_backend_registry, resolve_default_backend,
};
use crate::protected_config::validate_protected_file_metadata;
use crate::user_isolation::{
    UserAssignment, lookup_account_uid, validate_protected_user_isolation,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const VALID_BACKENDS: &[&str] = &["claude", "goose", "codex", "opencode", "pi"];
pub const ONESHOT_REASONER_BACKENDS: &[&str] = &["claude", "codex", "goose", "opencode", "pi"];
pub const VALID_CLIENT_ADAPTERS: &[&str] = &["telegram", "workshop"];
pub const EFFORT_LEVELS: &[&str] = &["low", "medium", "high", "xhigh", "max"];
pub const CODEX_EFFORT_LEVELS: &[&str] = &["minimal", "low", "medium", "high", "xhigh"];
pub const OPEN_ENDED_PROVIDERS: &[&str] = &["openrouter", "ollama"];
pub const CODEX_DEFAULT_MODEL: &str = "gpt-5.5";
pub const DEPLOYMENT_MODE_ENV: &str = "SPEAR_DEPLOYMENT_MODE";

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    Protected,
    SingleUser,
}

impl DeploymentMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Protected => "protected",
            Self::SingleUser => "single_user",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRole {
    Agent,
    PrReview,
    IssueTriage,
    BehavioralJudge,
    BehavioralGen,
    MemoryExtraction,
    MemoryEpisode,
    MemoryReconciliation,
}

impl ModelRole {
    pub const ALL: &[Self] = &[
        Self::Agent,
        Self::PrReview,
        Self::IssueTriage,
        Self::BehavioralJudge,
        Self::BehavioralGen,
        Self::MemoryExtraction,
        Self::MemoryEpisode,
        Self::MemoryReconciliation,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::PrReview => "pr_review",
            Self::IssueTriage => "issue_triage",
            Self::BehavioralJudge => "behavioral_judge",
            Self::BehavioralGen => "behavioral_gen",
            Self::MemoryExtraction => "memory_extraction",
            Self::MemoryEpisode => "memory_episode",
            Self::MemoryReconciliation => "memory_reconciliation",
        }
    }

    pub fn tier(&self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::PrReview
            | Self::IssueTriage
            | Self::MemoryReconciliation
            | Self::BehavioralGen => "balanced",
            Self::MemoryExtraction | Self::MemoryEpisode | Self::BehavioralJudge => "cheap",
        }
    }
}

pub fn backend_providers(backend: &str) -> &'static [&'static str] {
    match backend {
        "claude" => &["anthropic"],
        "codex" => &["openai"],
        "opencode" | "goose" => &[
            "anthropic",
            "deepseek",
            "google",
            "ollama",
            "openai",
            "openrouter",
        ],
        "pi" => &[
            "anthropic",
            "deepseek",
            "github-copilot",
            "google",
            "ollama",
            "openai",
            "openai-codex",
            "openrouter",
        ],
        _ => &[],
    }
}

pub fn backend_needs_provider_prompt(backend: &str) -> bool {
    backend_providers(backend).len() > 1
}

pub fn provider_key_var(provider: &str) -> Option<&'static str> {
    match provider {
        "anthropic" => Some("ANTHROPIC_API_KEY"),
        "openai" => Some("OPENAI_API_KEY"),
        "google" => Some("GOOGLE_API_KEY"),
        "openrouter" => Some("OPENROUTER_API_KEY"),
        "deepseek" => Some("DEEPSEEK_API_KEY"),
        _ => None,
    }
}

pub fn provider_models(provider: &str) -> Option<&'static [(&'static str, &'static str)]> {
    match provider {
        "anthropic" => Some(&[
            ("fable", "\u{1f52e} Fable"),
            ("opus", "\u{1f9e0} Opus"),
            ("sonnet", "\u{26a1} Sonnet"),
            ("haiku", "\u{1fab6} Haiku"),
        ]),
        "openai" => Some(&[
            ("gpt-5.5-pro", "\u{1f7e3} GPT-5.5 Pro"),
            ("gpt-5.5", "\u{1f7e2} GPT-5.5"),
            ("gpt-5.4-pro", "\u{1f7e1} GPT-5.4 Pro"),
            ("gpt-5.4", "\u{1f7e1} GPT-5.4"),
            ("gpt-5.4-mini", "\u{1f7e0} GPT-5.4 Mini"),
            ("gpt-5.4-nano", "\u{1f535} GPT-5.4 Nano"),
        ]),
        "google" => Some(&[
            ("gemini-2.5-pro", "\u{264a} Gemini 2.5 Pro"),
            ("gemini-2.5-flash", "\u{264a} Gemini 2.5 Flash"),
            ("gemini-2.5-flash-lite", "\u{264a} Gemini 2.5 Flash Lite"),
        ]),
        "deepseek" => Some(&[
            ("deepseek-v4-pro", "DeepSeek V4 Pro"),
            ("deepseek-v4-flash", "DeepSeek V4 Flash"),
        ]),
        _ => None,
    }
}

pub const CLAUDE_MODELS: &[(&str, &str)] = &[
    ("fable", "\u{1f52e} Fable"),
    ("opus", "\u{1f9e0} Opus"),
    ("sonnet", "\u{26a1} Sonnet"),
    ("haiku", "\u{1fab6} Haiku"),
    ("best", "\u{1f3c6} Best available"),
    ("opus[1m]", "\u{1f9e0} Opus \u{00b7} 1M context"),
    ("opusplan", "\u{1f9e0} Opus plan / Sonnet execution"),
    ("sonnet[1m]", "\u{26a1} Sonnet \u{00b7} 1M context"),
];

pub const CODEX_MODELS: &[(&str, &str)] = &[
    ("gpt-5.6-sol", "\u{1f7e2} GPT-5.6 Sol"),
    ("gpt-5.6-terra", "\u{1f7e1} GPT-5.6 Terra"),
    ("gpt-5.6-luna", "\u{1f535} GPT-5.6 Luna"),
    ("gpt-5.5", "\u{1f7e2} GPT-5.5"),
    ("gpt-5.4", "\u{1f7e1} GPT-5.4"),
    ("gpt-5.4-mini", "\u{1f535} GPT-5.4 Mini"),
    ("gpt-5.3-codex", "\u{1f7e0} GPT-5.3 Codex"),
    ("gpt-5.3-codex-spark", "\u{26a1} GPT-5.3 Codex Spark"),
    ("gpt-5.2", "\u{1f7e4} GPT-5.2"),
];

pub fn provider_default_model(provider: &str) -> Option<&'static str> {
    match provider {
        "anthropic" => Some("opus"),
        "openai" => Some("gpt-5.5-pro"),
        "google" => Some("gemini-2.5-pro"),
        "deepseek" => Some("deepseek-v4-pro"),
        _ => None,
    }
}

pub fn canonicalize_model_for_backend(model: &str, backend: &str) -> String {
    if backend == "codex" && model == "gpt-5.6" {
        "gpt-5.6-sol".to_string()
    } else {
        model.to_string()
    }
}

pub fn get_effective_provider(backend: &str, llm_provider: &str) -> String {
    match backend {
        "claude" => "anthropic".to_string(),
        "codex" => "openai".to_string(),
        _ => llm_provider.to_string(),
    }
}

pub fn lookup_registry_model(
    backend: &str,
    provider: &str,
    role: ModelRole,
) -> Option<&'static str> {
    let tier = role.tier();
    match (backend, provider, tier) {
        ("claude", "anthropic", "agent" | "balanced") => Some("sonnet"),
        ("claude", "anthropic", "cheap") => Some("claude-haiku-4-5-20251001"),

        ("codex", "openai", "agent") => Some(CODEX_DEFAULT_MODEL),
        ("codex", "openai", "balanced") => Some("gpt-5.5"),
        ("codex", "openai", "cheap") => Some("gpt-5.6-luna"),

        ("opencode", "anthropic", "agent" | "balanced") => Some("anthropic/claude-sonnet-4-6"),
        ("opencode", "anthropic", "cheap") => Some("anthropic/claude-haiku-4-5"),
        ("opencode", "openai", "agent" | "balanced") => Some("openai/gpt-5.5"),
        ("opencode", "openai", "cheap") => Some("openai/gpt-5.4-mini"),
        ("opencode", "deepseek", "agent" | "balanced") => Some("deepseek/deepseek-v4-pro"),
        ("opencode", "deepseek", "cheap") => Some("deepseek/deepseek-v4-flash"),
        ("opencode", "google", "agent" | "balanced") => Some("google/gemini-2.5-pro"),
        ("opencode", "google", "cheap") => Some("google/gemini-2.5-flash"),
        ("opencode", "openrouter", "agent" | "balanced") => {
            Some("openrouter/anthropic/claude-sonnet-4-6")
        }
        ("opencode", "openrouter", "cheap") => Some("openrouter/anthropic/claude-haiku-4-5"),
        ("opencode", "ollama", "agent" | "balanced") => Some("ollama/llama4:70b"),
        ("opencode", "ollama", "cheap") => Some("ollama/llama4:8b"),

        ("goose", "anthropic", "agent" | "balanced") => Some("claude-sonnet-4-6"),
        ("goose", "anthropic", "cheap") => Some("claude-haiku-4-5"),
        ("goose", "openai", "agent") => Some("gpt-5.5-pro"),
        ("goose", "openai", "balanced") => Some("gpt-5.5"),
        ("goose", "openai", "cheap") => Some("gpt-5.4-mini"),
        ("goose", "deepseek", "agent" | "balanced") => Some("deepseek-v4-pro"),
        ("goose", "deepseek", "cheap") => Some("deepseek-v4-flash"),
        ("goose", "google", "agent" | "balanced") => Some("gemini-2.5-pro"),
        ("goose", "google", "cheap") => Some("gemini-2.5-flash"),
        ("goose", "openrouter", "agent" | "balanced") => {
            Some("openrouter/anthropic/claude-sonnet-4-6")
        }
        ("goose", "openrouter", "cheap") => Some("openrouter/anthropic/claude-haiku-4-5"),
        ("goose", "ollama", "agent" | "balanced") => Some("llama4:70b"),
        ("goose", "ollama", "cheap") => Some("llama4:8b"),

        ("pi", "anthropic", "agent" | "balanced") => Some("anthropic/claude-sonnet-4-6"),
        ("pi", "anthropic", "cheap") => Some("anthropic/claude-haiku-4-5"),
        ("pi", "openai", "agent" | "balanced") => Some("openai/gpt-5.5"),
        ("pi", "openai", "cheap") => Some("openai/gpt-5.4-mini"),
        ("pi", "deepseek", "agent" | "balanced") => Some("deepseek/deepseek-v4-pro"),
        ("pi", "deepseek", "cheap") => Some("deepseek/deepseek-v4-flash"),
        ("pi", "google", "agent" | "balanced") => Some("google/gemini-2.5-pro"),
        ("pi", "google", "cheap") => Some("google/gemini-2.5-flash"),
        ("pi", "openrouter", "agent" | "balanced") => {
            Some("openrouter/anthropic/claude-sonnet-4.6")
        }
        ("pi", "openrouter", "cheap") => Some("openrouter/anthropic/claude-haiku-4.5"),
        ("pi", "ollama", "agent" | "balanced") => Some("ollama/llama4:70b"),
        ("pi", "ollama", "cheap") => Some("ollama/llama4:8b"),
        ("pi", "openai-codex", "agent" | "balanced") => Some("openai-codex/gpt-5.5"),
        ("pi", "openai-codex", "cheap") => Some("openai-codex/gpt-5.4-mini"),
        ("pi", "github-copilot", "agent" | "balanced") => Some("github-copilot/gpt-5.5"),
        ("pi", "github-copilot", "cheap") => Some("github-copilot/gpt-5-mini"),
        _ => None,
    }
}

pub fn get_model_for(
    role: ModelRole,
    backend: &str,
    provider: &str,
    override_model: &str,
) -> Result<String, ConfigError> {
    if !override_model.is_empty() {
        return Ok(override_model.to_string());
    }
    let eff = if provider.is_empty() {
        get_effective_provider(backend, provider)
    } else {
        provider.to_string()
    };
    lookup_registry_model(backend, &eff, role)
        .map(str::to_string)
        .ok_or_else(|| {
            ConfigError(format!(
                "No registry entry for (backend={backend}, provider={eff}, role={})",
                role.as_str()
            ))
        })
}

pub fn is_opencode_model_shape(model: &str) -> bool {
    if model.is_empty() || !model.contains('/') {
        return false;
    }
    let parts: Vec<&str> = model.split('/').collect();
    parts.len() >= 2 && parts.iter().all(|p| !p.is_empty())
}

pub fn is_pi_model_shape(model: &str, provider: &str) -> bool {
    if model.is_empty() {
        return false;
    }
    if !model.contains('/') {
        return !provider.is_empty() && !model.trim().is_empty();
    }
    let parts: Vec<&str> = model.split('/').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    provider.is_empty() || parts[0] == provider
}

fn fnmatch_simple(text: &str, pattern: &str) -> bool {
    // Simple glob supporting `*` and `?`
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let mut dp = vec![vec![false; p.len() + 1]; t.len() + 1];
    dp[0][0] = true;
    for j in 1..=p.len() {
        if p[j - 1] == '*' {
            dp[0][j] = dp[0][j - 1];
        }
    }
    for i in 1..=t.len() {
        for j in 1..=p.len() {
            if p[j - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[j - 1] == '?' || p[j - 1] == t[i - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[t.len()][p.len()]
}

pub fn model_allowed_by_registry(model: &str, backend: &str, allowed_models: &[String]) -> bool {
    if allowed_models.iter().any(|pat| fnmatch_simple(model, pat)) {
        return true;
    }
    if backend == "claude" && model.starts_with("claude-") {
        let legacy: BTreeSet<&str> = allowed_models.iter().map(String::as_str).collect();
        let old_aliases = BTreeSet::from(["haiku", "opus", "sonnet"]);
        if legacy == old_aliases {
            return true;
        }
    }
    false
}

pub fn validate_model_for_provider(model: &str, provider: &str) -> bool {
    if OPEN_ENDED_PROVIDERS.contains(&provider) {
        return true;
    }
    let Some(models) = provider_models(provider) else {
        return true;
    };
    models.iter().any(|(k, _)| *k == model)
}

pub fn validate_model_for_backend_policy(
    model: &str,
    backend: &str,
    eff_provider: &str,
    allowed_models: Option<&[String]>,
) -> bool {
    let base_allowed = if backend == "codex" {
        CODEX_MODELS.iter().any(|(k, _)| *k == model)
    } else if backend == "claude" && eff_provider == "anthropic" {
        CLAUDE_MODELS.iter().any(|(k, _)| *k == model) || model.starts_with("claude-")
    } else if backend == "opencode" {
        is_opencode_model_shape(model)
    } else if backend == "pi" {
        is_pi_model_shape(model, eff_provider)
    } else if backend == "goose" && eff_provider == "anthropic" && model.starts_with("claude-") {
        true
    } else {
        validate_model_for_provider(model, eff_provider)
    };
    if !base_allowed {
        return false;
    }
    match allowed_models {
        None => true,
        Some(list) => model_allowed_by_registry(model, backend, list),
    }
}

pub fn validate_model_for_backend(model: &str, backend: &str, eff_provider: &str) -> bool {
    let allowed: Option<Vec<String>> = if backend_registry_is_authoritative() {
        match load_backend_registry(None) {
            Ok(reg) => match reg.get(backend) {
                Some(entry) if !entry.allowed_models.is_empty() => {
                    Some(entry.allowed_models.clone())
                }
                Some(_) => None,
                None => Some(Vec::new()),
            },
            Err(_) => Some(Vec::new()),
        }
    } else {
        None
    };
    validate_model_for_backend_policy(model, backend, eff_provider, allowed.as_deref())
}

pub fn normalize_workshop_lan_host(value: &str) -> Result<String, ConfigError> {
    let candidate = value.trim();
    if candidate.is_empty() {
        return Ok(String::new());
    }
    let Ok(IpAddr::V4(v4)) = candidate.parse::<IpAddr>() else {
        return Err(ConfigError(
            "must be an empty value or a non-loopback private IPv4 address".into(),
        ));
    };
    if !v4.is_private() || v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() {
        return Err(ConfigError(
            "must be a non-loopback private IPv4 address".into(),
        ));
    }
    Ok(v4.to_string())
}

pub fn parse_enabled_adapters(value: Option<&str>) -> Result<BTreeSet<String>, ConfigError> {
    let Some(raw) = value else {
        return Ok(VALID_CLIENT_ADAPTERS
            .iter()
            .map(|s| (*s).to_string())
            .collect());
    };
    if raw.trim().is_empty() {
        return Err(ConfigError(
            "must enable at least one client adapter".into(),
        ));
    }
    let adapters: BTreeSet<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if adapters.is_empty() {
        return Err(ConfigError(
            "must enable at least one client adapter".into(),
        ));
    }
    for a in &adapters {
        if !VALID_CLIENT_ADAPTERS.contains(&a.as_str()) {
            return Err(ConfigError(format!(
                "contains unsupported adapter(s): {a}; expected: {}",
                VALID_CLIENT_ADAPTERS.join(", ")
            )));
        }
    }
    Ok(adapters)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub path: PathBuf,
    pub model: Option<String>,
    pub timeout: Option<u64>,
    pub env: BTreeMap<String, String>,
    pub system_prompt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryProjectConfig {
    pub project_id: String,
    pub display_name: String,
    pub workspace_roots: Vec<PathBuf>,
    pub memory_enabled: bool,
    pub default_scope_for_new_facts: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfig {
    pub telegram_id: i64,
    pub name: String,
    pub role: String,
    pub github: Option<String>,
    pub os_user: Option<String>,
    pub runtime_profile_id: Option<String>,
    pub home_workspace: Option<PathBuf>,
    pub model: Option<String>,
    pub timeout: Option<u64>,
    pub workspace_base: Option<PathBuf>,
    pub allowed_workspaces: Vec<PathBuf>,
    pub backend: Option<String>,
    pub provider: Option<String>,
    pub github_repos: Vec<String>,
    pub github_notify_chat_id: Option<i64>,
    pub pr_review: Option<bool>,
    pub issue_triage: Option<bool>,
    pub allowed_triage_projects: Vec<String>,
    pub allowed_services: Vec<String>,
    pub models: Option<BTreeMap<String, String>>,
}

impl UserConfig {
    pub fn authorizes_github_repo(&self, repo: &str) -> bool {
        let normalized = repo.trim().to_ascii_lowercase();
        !normalized.is_empty()
            && self
                .github_repos
                .iter()
                .any(|r| r.trim().to_ascii_lowercase() == normalized)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub project_root: PathBuf,
    pub data_dir: PathBuf,
    pub telegram_bot_token: Option<String>,
    pub allowed_user_ids: HashSet<i64>,
    pub enabled_adapters: BTreeSet<String>,
    pub initial_workshop_provisioning: Option<String>,
    pub telegram_webhook_url: Option<String>,
    pub telegram_webhook_secret: Option<String>,
    pub default_model: String,
    pub default_models: BTreeMap<String, String>,
    pub default_timeout: u64,
    pub agent_max_session_hours: f64,
    pub agent_idle_timeout: u64,
    pub claude_autocompact_pct: u32,
    pub claude_effort_level: String,
    pub codex_auth_mode: String,
    pub codex_effort_level: String,
    pub turn_deadline_seconds: u64,
    pub codex_turn_deadline_seconds: u64,
    pub session_db_path: PathBuf,
    pub webhook_port: u16,
    pub workshop_lan_host: String,
    pub github_webhook_secret: String,
    pub generic_webhook_secret: String,
    pub deployment_mode: DeploymentMode,
    pub voice_enabled: bool,
    pub whisper_model_path: PathBuf,
    pub tts_enabled: bool,
    pub piper_model_dir: PathBuf,
    pub workspace_base: Option<PathBuf>,
    pub allowed_workspaces: Vec<PathBuf>,
    pub workspace_configs: BTreeMap<PathBuf, WorkspaceConfig>,
    pub model_catalogue_refresh_interval_s: u64,
    pub model_catalogue_refresh_timeout_s: u64,
    pub memory_projects: BTreeMap<String, MemoryProjectConfig>,
    pub pr_review_timeout_s: u64,
    pub github_repo: String,
    pub spec_dir: String,
    pub file_retention_days: u64,
    pub user_configs: BTreeMap<i64, UserConfig>,
    pub totp_session_minutes: u64,
    pub totp_challenge_seconds: u64,
    pub totp_lockout_attempts: u32,
    pub totp_lockout_minutes: u32,
    pub default_backend: String,
    pub default_provider: String,
    pub memory_enabled: bool,
    pub memory_search_limit: usize,
    pub memory_token_budget: usize,
    pub memory_embedding_model: String,
    pub memory_extraction_enabled: bool,
    pub memory_extraction_timeout_s: u64,
    pub episode_classifier_context_turns: usize,
    pub memory_consolidation_candidates_n: usize,
    pub memory_episode_timeout_s: u64,
    pub memory_search_floor: f64,
    pub memory_duplicate_threshold: f64,
}

impl Config {
    pub fn default_for_tests(data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
        Self {
            project_root: dir.clone(),
            data_dir: dir.clone(),
            telegram_bot_token: None,
            allowed_user_ids: HashSet::new(),
            enabled_adapters: BTreeSet::from(["workshop".into()]),
            initial_workshop_provisioning: None,
            telegram_webhook_url: None,
            telegram_webhook_secret: None,
            default_model: "sonnet".into(),
            default_models: BTreeMap::new(),
            default_timeout: 120,
            agent_max_session_hours: 0.0,
            agent_idle_timeout: 1800,
            claude_autocompact_pct: 0,
            claude_effort_level: "high".into(),
            codex_auth_mode: "subscription".into(),
            codex_effort_level: String::new(),
            turn_deadline_seconds: 3600,
            codex_turn_deadline_seconds: 3600,
            session_db_path: dir.join("spear.db"),
            webhook_port: 8080,
            workshop_lan_host: String::new(),
            github_webhook_secret: String::new(),
            generic_webhook_secret: String::new(),
            deployment_mode: DeploymentMode::SingleUser,
            voice_enabled: false,
            whisper_model_path: dir.join("models/ggml-base.en.bin"),
            tts_enabled: false,
            piper_model_dir: dir.join("models/piper"),
            workspace_base: None,
            allowed_workspaces: Vec::new(),
            workspace_configs: BTreeMap::new(),
            model_catalogue_refresh_interval_s: 0,
            model_catalogue_refresh_timeout_s: 30,
            memory_projects: BTreeMap::new(),
            pr_review_timeout_s: 900,
            github_repo: String::new(),
            spec_dir: "specs".into(),
            file_retention_days: 0,
            user_configs: BTreeMap::new(),
            totp_session_minutes: 30,
            totp_challenge_seconds: 120,
            totp_lockout_attempts: 3,
            totp_lockout_minutes: 15,
            default_backend: "claude".into(),
            default_provider: "anthropic".into(),
            memory_enabled: false,
            memory_search_limit: 10,
            memory_token_budget: 2000,
            memory_embedding_model: "all-MiniLM-L6-v2".into(),
            memory_extraction_enabled: false,
            memory_extraction_timeout_s: 10,
            episode_classifier_context_turns: 3,
            memory_consolidation_candidates_n: 8,
            memory_episode_timeout_s: 120,
            memory_search_floor: 0.3,
            memory_duplicate_threshold: 0.9,
        }
    }

    pub fn telegram_enabled(&self) -> bool {
        self.enabled_adapters.contains("telegram")
    }

    pub fn workshop_enabled(&self) -> bool {
        self.enabled_adapters.contains("workshop")
    }

    pub fn protected_install(&self) -> bool {
        self.deployment_mode == DeploymentMode::Protected
    }

    pub fn get_user_config(&self, chat_id: i64) -> Option<&UserConfig> {
        self.user_configs.get(&chat_id)
    }
}

pub fn get_user_backend_and_provider(
    user_config: Option<&UserConfig>,
    config: &Config,
) -> (String, String) {
    let backend = user_config
        .and_then(|u| u.backend.clone())
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| config.default_backend.clone());
    let raw_provider = user_config
        .and_then(|u| u.provider.clone())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| config.default_provider.clone());
    let eff = get_effective_provider(&backend, &raw_provider);
    (backend, eff)
}

pub fn resolve_project_root() -> PathBuf {
    if let Ok(val) = std::env::var("SPEAR_INSTALL_DIR") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn resolve_data_dir(project_root: &Path) -> PathBuf {
    if let Ok(val) = std::env::var("SPEAR_DATA_DIR") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    project_root.to_path_buf()
}

pub fn is_workspace_allowed(path: &Path, base: Option<&Path>, allowed: &[PathBuf]) -> bool {
    if base.is_none() && allowed.is_empty() {
        return true;
    }
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let in_base = base
        .map(|b| fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf()))
        .is_some_and(|rb| resolved.starts_with(&rb));
    let in_allowed = allowed.contains(&resolved);
    in_base || in_allowed
}

fn parse_bool_env(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(val) => matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        ),
        Err(_) => default,
    }
}

fn parse_u64_env(name: &str, default: u64, min: u64) -> Result<u64, ConfigError> {
    let Ok(raw) = std::env::var(name) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let v: u64 = trimmed
        .parse()
        .map_err(|_| ConfigError(format!("{name} must be an integer, got {trimmed:?}")))?;
    if v < min {
        return Err(ConfigError(format!("{name} must be >= {min}, got {v}")));
    }
    Ok(v)
}

fn parse_f64_env(name: &str, default: f64, min: f64, max: f64) -> Result<f64, ConfigError> {
    let Ok(raw) = std::env::var(name) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let v: f64 = trimmed
        .parse()
        .map_err(|_| ConfigError(format!("{name} must be a number, got {trimmed:?}")))?;
    if !v.is_finite() || v < min || v > max {
        return Err(ConfigError(format!(
            "{name} must be between {min} and {max}, got {v}"
        )));
    }
    Ok(v)
}

pub fn resolve_deployment_mode(project_root: &Path) -> DeploymentMode {
    if let Ok(val) = std::env::var(DEPLOYMENT_MODE_ENV) {
        if val.trim() == "protected" {
            return DeploymentMode::Protected;
        }
        if val.trim() == "single_user" {
            return DeploymentMode::SingleUser;
        }
    }
    if project_root.join(".env").is_file() {
        return DeploymentMode::SingleUser;
    }
    if Path::new("/etc/spear/env").is_file() {
        return DeploymentMode::Protected;
    }
    DeploymentMode::SingleUser
}

pub fn load_dotenv_for_mode(project_root: &Path, mode: DeploymentMode) {
    if mode == DeploymentMode::Protected {
        let protected_env = Path::new("/etc/spear/env");
        if protected_env.is_file() {
            let _ = dotenvy::from_path(protected_env);
        }
    } else {
        let local_env = project_root.join(".env");
        if local_env.is_file() {
            let _ = dotenvy::from_path(local_env);
        }
    }
}

pub fn users_yaml_path(mode: DeploymentMode) -> PathBuf {
    if let Ok(override_path) = std::env::var("SPEAR_USERS_YAML") {
        let t = override_path.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if mode == DeploymentMode::Protected {
        PathBuf::from("/etc/spear/users.yaml")
    } else {
        let base = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("spear/users.yaml")
    }
}

pub fn load_users_yaml(
    path: &Path,
    required: bool,
) -> Result<BTreeMap<i64, UserConfig>, ConfigError> {
    if !path.is_file() {
        if required {
            return Err(ConfigError(format!(
                "users.yaml not found at {}",
                path.display()
            )));
        }
        return Ok(BTreeMap::new());
    }
    let content = fs::read_to_string(path)
        .map_err(|e| ConfigError(format!("could not read {}: {e}", path.display())))?;
    let raw: serde_yaml::Value = serde_yaml::from_str(&content)
        .map_err(|e| ConfigError(format!("invalid YAML in {}: {e}", path.display())))?;
    let Some(users_seq) = raw.get("users").and_then(|v| v.as_sequence()) else {
        return Err(ConfigError(format!(
            "{}: missing 'users' list",
            path.display()
        )));
    };
    let mut map = BTreeMap::new();
    for item in users_seq {
        let telegram_id = item
            .get("telegram_id")
            .and_then(|v| v.as_i64())
            .filter(|id| *id > 0)
            .ok_or_else(|| {
                ConfigError(format!(
                    "{}: user missing positive telegram_id",
                    path.display()
                ))
            })?;
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConfigError(format!(
                    "{}: user {telegram_id} missing name",
                    path.display()
                ))
            })?
            .to_string();
        let role = item
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("user")
            .to_string();
        let get_str = |k: &str| {
            item.get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let get_str_list = |k: &str| -> Vec<String> {
            item.get(k)
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let get_path_list =
            |k: &str| -> Vec<PathBuf> { get_str_list(k).into_iter().map(PathBuf::from).collect() };
        let models = item.get("models").and_then(|v| v.as_mapping()).map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str()?.to_string())))
                .collect::<BTreeMap<String, String>>()
        });
        let model = get_str("model");
        let models = match (models, &model) {
            (Some(mut m), Some(single)) if !m.contains_key("agent") => {
                m.insert("agent".into(), single.clone());
                Some(m)
            }
            (None, Some(single)) => Some(BTreeMap::from([("agent".into(), single.clone())])),
            (other, _) => other,
        };
        map.insert(
            telegram_id,
            UserConfig {
                telegram_id,
                name,
                role,
                github: get_str("github"),
                os_user: get_str("os_user"),
                runtime_profile_id: get_str("runtime_profile_id"),
                home_workspace: get_str("home_workspace").map(PathBuf::from),
                model,
                timeout: item.get("timeout").and_then(|v| v.as_u64()),
                workspace_base: get_str("workspace_base").map(PathBuf::from),
                allowed_workspaces: get_path_list("allowed_workspaces"),
                backend: get_str("backend")
                    .or_else(|| get_str("default_backend"))
                    .or_else(|| get_str("agent_backend")),
                provider: get_str("provider").or_else(|| get_str("llm_provider")),
                github_repos: get_str_list("github_repos"),
                github_notify_chat_id: item.get("github_notify_chat_id").and_then(|v| v.as_i64()),
                pr_review: item.get("pr_review").and_then(|v| v.as_bool()),
                issue_triage: item.get("issue_triage").and_then(|v| v.as_bool()),
                allowed_triage_projects: get_str_list("allowed_triage_projects"),
                allowed_services: get_str_list("allowed_services"),
                models,
            },
        );
    }
    Ok(map)
}

pub fn load_config() -> Result<Config, ConfigError> {
    let project_root = resolve_project_root();
    let data_dir = resolve_data_dir(&project_root);
    let deployment_mode = resolve_deployment_mode(&project_root);
    load_dotenv_for_mode(&project_root, deployment_mode);

    let enabled_adapters =
        parse_enabled_adapters(std::env::var("SPEAR_ENABLED_ADAPTERS").ok().as_deref())?;
    let telegram_enabled = enabled_adapters.contains("telegram");

    let telegram_bot_token = std::env::var("TELEGRAM_BOT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if telegram_enabled && telegram_bot_token.is_none() {
        return Err(ConfigError(
            "TELEGRAM_BOT_TOKEN is required when the telegram adapter is enabled".into(),
        ));
    }

    let telegram_webhook_url = std::env::var("TELEGRAM_WEBHOOK_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let telegram_webhook_secret = std::env::var("TELEGRAM_WEBHOOK_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let raw_backend = std::env::var("DEFAULT_BACKEND")
        .ok()
        .or_else(|| std::env::var("AGENT_BACKEND").ok())
        .unwrap_or_default();
    let default_backend = if raw_backend.trim().is_empty() && !backend_registry_is_authoritative() {
        "claude".to_string()
    } else {
        resolve_default_backend(&raw_backend).map_err(|e| ConfigError(e.to_string()))?
    };

    let raw_provider = std::env::var("DEFAULT_PROVIDER")
        .ok()
        .or_else(|| std::env::var("LLM_PROVIDER").ok())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let default_provider = get_effective_provider(&default_backend, &raw_provider);

    let raw_default_model = std::env::var("DEFAULT_MODEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let default_model = match raw_default_model {
        Some(m) => canonicalize_model_for_backend(&m, &default_backend),
        None => get_model_for(ModelRole::Agent, &default_backend, &default_provider, "")?,
    };

    let default_models: BTreeMap<String, String> = match std::env::var("DEFAULT_MODELS_JSON")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|e| ConfigError(format!("DEFAULT_MODELS_JSON is invalid JSON: {e}")))?,
        None => BTreeMap::new(),
    };

    let claude_effort_level = std::env::var("CLAUDE_EFFORT_LEVEL")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "high".into());
    if !EFFORT_LEVELS.contains(&claude_effort_level.as_str()) {
        return Err(ConfigError(format!(
            "CLAUDE_EFFORT_LEVEL={claude_effort_level:?} is invalid; expected one of {}",
            EFFORT_LEVELS.join(", ")
        )));
    }

    let codex_effort_level = std::env::var("CODEX_EFFORT_LEVEL")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    if !codex_effort_level.is_empty() && !CODEX_EFFORT_LEVELS.contains(&codex_effort_level.as_str())
    {
        return Err(ConfigError(format!(
            "CODEX_EFFORT_LEVEL={codex_effort_level:?} is invalid"
        )));
    }

    let codex_auth_mode = std::env::var("CODEX_AUTH_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "subscription".into());
    if codex_auth_mode != "subscription" && codex_auth_mode != "api_key" {
        return Err(ConfigError(
            "CODEX_AUTH_MODE must be 'subscription' or 'api_key'".into(),
        ));
    }

    let turn_deadline_seconds = parse_u64_env("TURN_DEADLINE_SECONDS", 3600, 1)?;
    let codex_turn_deadline_seconds =
        parse_u64_env("CODEX_TURN_DEADLINE_SECONDS", turn_deadline_seconds, 1)?;

    let workshop_lan_host =
        normalize_workshop_lan_host(&std::env::var("WORKSHOP_LAN_HOST").unwrap_or_default())?;
    if !workshop_lan_host.is_empty() && !enabled_adapters.contains("workshop") {
        return Err(ConfigError(
            "WORKSHOP_LAN_HOST requires the 'workshop' adapter to be enabled".into(),
        ));
    }

    let users_path = users_yaml_path(deployment_mode);
    if deployment_mode == DeploymentMode::Protected && users_path.is_file() {
        validate_protected_file_metadata(&users_path, Some(0o600), true, false)
            .map_err(|e| ConfigError(e.to_string()))?;
    }
    let user_configs = load_users_yaml(&users_path, telegram_enabled)?;
    if deployment_mode == DeploymentMode::Protected && telegram_enabled {
        let service_user = std::env::var("USER").unwrap_or_else(|_| "spear".into());
        let service_uid = lookup_account_uid(&service_user);
        let assignments: Vec<UserAssignment> = user_configs
            .values()
            .map(|u| UserAssignment {
                telegram_id: u.telegram_id,
                name: u.name.clone(),
                os_user: u.os_user.clone(),
            })
            .collect();
        validate_protected_user_isolation(
            &assignments,
            &service_user,
            Some(lookup_account_uid),
            service_uid,
        )
        .map_err(|e| ConfigError(e.to_string()))?;
    }
    let allowed_user_ids: HashSet<i64> = user_configs.keys().copied().collect();

    let memory_enabled = parse_bool_env("MEMORY_ENABLED", false);
    let memory_extraction_enabled =
        memory_enabled && parse_bool_env("MEMORY_EXTRACTION_ENABLED", false);

    let mut cfg = Config::default_for_tests(&data_dir);
    cfg.project_root = project_root.clone();
    cfg.data_dir = data_dir.clone();
    cfg.telegram_bot_token = telegram_bot_token;
    cfg.allowed_user_ids = allowed_user_ids;
    cfg.enabled_adapters = enabled_adapters;
    cfg.initial_workshop_provisioning = std::env::var("SPEAR_WORKSHOP_BOOTSTRAP")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    cfg.telegram_webhook_url = telegram_webhook_url;
    cfg.telegram_webhook_secret = telegram_webhook_secret;
    cfg.default_model = default_model;
    cfg.default_models = default_models;
    cfg.default_timeout = parse_u64_env("DEFAULT_TIMEOUT", 120, 1)?;
    cfg.agent_max_session_hours = parse_f64_env("AGENT_MAX_SESSION_HOURS", 0.0, 0.0, 10000.0)?;
    cfg.agent_idle_timeout = parse_u64_env("AGENT_IDLE_TIMEOUT", 1800, 0)?;
    cfg.claude_autocompact_pct = parse_u64_env("CLAUDE_AUTOCOMPACT_PCT", 0, 0)? as u32;
    cfg.claude_effort_level = claude_effort_level;
    cfg.codex_auth_mode = codex_auth_mode;
    cfg.codex_effort_level = codex_effort_level;
    cfg.turn_deadline_seconds = turn_deadline_seconds;
    cfg.codex_turn_deadline_seconds = codex_turn_deadline_seconds;
    cfg.session_db_path = data_dir.join("spear.db");
    cfg.webhook_port = parse_u64_env("WEBHOOK_PORT", 8080, 1)? as u16;
    cfg.workshop_lan_host = workshop_lan_host;
    cfg.github_webhook_secret = std::env::var("GITHUB_WEBHOOK_SECRET").unwrap_or_default();
    cfg.generic_webhook_secret = std::env::var("GENERIC_WEBHOOK_SECRET").unwrap_or_default();
    cfg.deployment_mode = deployment_mode;
    cfg.voice_enabled = parse_bool_env("VOICE_ENABLED", false);
    cfg.whisper_model_path = project_root.join("models/ggml-base.en.bin");
    cfg.tts_enabled = parse_bool_env("TTS_ENABLED", false);
    cfg.piper_model_dir = project_root.join("models/piper");
    cfg.workspace_base = std::env::var("WORKSPACE_BASE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    cfg.allowed_workspaces = std::env::var("ALLOWED_WORKSPACES")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default();
    cfg.model_catalogue_refresh_interval_s =
        parse_u64_env("MODEL_CATALOGUE_REFRESH_INTERVAL_S", 0, 0)?;
    cfg.model_catalogue_refresh_timeout_s =
        parse_u64_env("MODEL_CATALOGUE_REFRESH_TIMEOUT_S", 30, 1)?;
    cfg.pr_review_timeout_s = parse_u64_env("PR_REVIEW_TIMEOUT_S", 900, 1)?;
    cfg.github_repo = std::env::var("GITHUB_REPO").unwrap_or_default();
    cfg.spec_dir = std::env::var("SPEC_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "specs".into());
    cfg.file_retention_days = parse_u64_env("FILE_RETENTION_DAYS", 0, 0)?;
    cfg.user_configs = user_configs;
    cfg.totp_session_minutes = parse_u64_env("TOTP_SESSION_MINUTES", 30, 1)?;
    cfg.totp_challenge_seconds = parse_u64_env("TOTP_CHALLENGE_SECONDS", 120, 1)?;
    cfg.totp_lockout_attempts = parse_u64_env("TOTP_LOCKOUT_ATTEMPTS", 3, 1)? as u32;
    cfg.totp_lockout_minutes = parse_u64_env("TOTP_LOCKOUT_MINUTES", 15, 1)? as u32;
    cfg.default_backend = default_backend;
    cfg.default_provider = default_provider;
    cfg.memory_enabled = memory_enabled;
    cfg.memory_search_limit = parse_u64_env("MEMORY_SEARCH_LIMIT", 10, 1)? as usize;
    cfg.memory_token_budget = parse_u64_env("MEMORY_TOKEN_BUDGET", 2000, 1)? as usize;
    cfg.memory_embedding_model = std::env::var("MEMORY_EMBEDDING_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "all-MiniLM-L6-v2".into());
    cfg.memory_extraction_enabled = memory_extraction_enabled;
    cfg.memory_extraction_timeout_s = parse_u64_env("MEMORY_EXTRACTION_TIMEOUT_S", 10, 1)?;
    cfg.episode_classifier_context_turns =
        parse_u64_env("EPISODE_CLASSIFIER_CONTEXT_TURNS", 3, 0)? as usize;
    cfg.memory_consolidation_candidates_n =
        parse_u64_env("MEMORY_CONSOLIDATION_CANDIDATES_N", 8, 0)? as usize;
    cfg.memory_episode_timeout_s = parse_u64_env("MEMORY_EPISODE_TIMEOUT_S", 120, 10)?;
    cfg.memory_search_floor = parse_f64_env("MEMORY_SEARCH_FLOOR", 0.3, 0.0, 1.0)?;
    cfg.memory_duplicate_threshold = parse_f64_env("MEMORY_DUPLICATE_THRESHOLD", 0.9, 0.3, 1.01)?;

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_registry_complete_for_all_backends() {
        for backend in VALID_BACKENDS {
            for provider in backend_providers(backend) {
                for role in ModelRole::ALL {
                    let m = get_model_for(*role, backend, provider, "").unwrap();
                    assert!(!m.is_empty());
                    if *backend == "codex" {
                        assert!(CODEX_MODELS.iter().any(|(k, _)| *k == m));
                    }
                    if *backend == "opencode" {
                        assert!(is_opencode_model_shape(&m));
                    }
                    if *backend == "pi" {
                        assert!(is_pi_model_shape(&m, provider));
                    }
                }
            }
        }
    }

    #[test]
    fn workshop_lan_host_rejects_loopback_and_public() {
        assert_eq!(normalize_workshop_lan_host("").unwrap(), "");
        assert_eq!(normalize_workshop_lan_host("10.0.0.5").unwrap(), "10.0.0.5");
        assert!(normalize_workshop_lan_host("127.0.0.1").is_err());
        assert!(normalize_workshop_lan_host("8.8.8.8").is_err());
        assert!(normalize_workshop_lan_host("0.0.0.0").is_err());
    }
}
