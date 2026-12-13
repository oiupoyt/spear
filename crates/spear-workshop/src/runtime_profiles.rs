//! Protected runtime-profile registry (`/etc/spear/runtime-profiles.yaml`).

use serde::{Deserialize, Serialize};
use spear_core::config::DeploymentMode;
use spear_core::protected_config::validate_protected_file_metadata;
use spear_core::user_isolation::lookup_account_uid;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_RUNTIME_PROFILES_YAML: &str = "/etc/spear/runtime-profiles.yaml";
pub const RUNTIME_PROFILES_YAML_ENV: &str = "SPEAR_RUNTIME_PROFILES_YAML";

#[derive(Debug, Error)]
#[error("{0}")]
pub struct RuntimeProfileError(pub String);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendOption {
    pub option_id: String,
    pub backend: String,
    pub provider: String,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeProfile {
    pub profile_id: String,
    pub display_name: String,
    pub os_user: Option<String>,
    pub backend: String,
    pub provider: String,
    pub model: String,
    pub timeout_seconds: u64,
    pub maximum_timeout_seconds: u64,
    #[serde(default)]
    pub allowed_services: Vec<String>,
    pub home_workspace: Option<PathBuf>,
    pub workspace_base: Option<PathBuf>,
    #[serde(default)]
    pub allowed_workspaces: Vec<PathBuf>,
    #[serde(default)]
    pub backend_options: Vec<BackendOption>,
    pub github_login: Option<String>,
    #[serde(default)]
    pub github_repos: Vec<String>,
    #[serde(default)]
    pub pr_review: bool,
    #[serde(default)]
    pub issue_triage: bool,
    #[serde(default)]
    pub allowed_triage_projects: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeProfileRegistry {
    pub profiles: BTreeMap<String, RuntimeProfile>,
}

impl RuntimeProfileRegistry {
    pub fn load(mode: DeploymentMode) -> Result<Self, RuntimeProfileError> {
        let path = if let Ok(p) = std::env::var(RUNTIME_PROFILES_YAML_ENV) {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else {
                PathBuf::from(DEFAULT_RUNTIME_PROFILES_YAML)
            }
        } else if mode == DeploymentMode::Protected {
            PathBuf::from(DEFAULT_RUNTIME_PROFILES_YAML)
        } else {
            return Ok(Self::default());
        };

        if !path.is_file() {
            return Ok(Self::default());
        }
        if mode == DeploymentMode::Protected {
            validate_protected_file_metadata(&path, Some(0o600), true, false)
                .map_err(|e| RuntimeProfileError(e.to_string()))?;
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| RuntimeProfileError(format!("read {}: {e}", path.display())))?;
        let doc: serde_yaml::Value = serde_yaml::from_str(&raw)
            .map_err(|e| RuntimeProfileError(format!("invalid YAML in {}: {e}", path.display())))?;
        let mut profiles = BTreeMap::new();
        if let Some(map) = doc.get("runtime_profiles").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                let Some(id) = k.as_str() else { continue };
                let mut prof: RuntimeProfile = serde_yaml::from_value(v.clone())
                    .map_err(|e| RuntimeProfileError(format!("profile {id}: {e}")))?;
                prof.profile_id = id.to_string();
                profiles.insert(id.to_string(), prof);
            }
        }
        Ok(Self { profiles })
    }

    pub fn validate_protected_os_users(
        &self,
        service_user: &str,
    ) -> Result<(), RuntimeProfileError> {
        let svc_uid = lookup_account_uid(service_user);
        for (id, p) in &self.profiles {
            if let Some(ref u) = p.os_user {
                if u == service_user {
                    return Err(RuntimeProfileError(format!(
                        "runtime profile {id} cannot use service account {service_user}"
                    )));
                }
                let uid = lookup_account_uid(u).ok_or_else(|| {
                    RuntimeProfileError(format!(
                        "runtime profile {id} references nonexistent OS user {u}"
                    ))
                })?;
                if svc_uid == Some(uid) {
                    return Err(RuntimeProfileError(format!(
                        "runtime profile {id} OS user {u} shares service UID {uid}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn get(&self, profile_id: &str) -> Option<&RuntimeProfile> {
        self.profiles.get(profile_id)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), RuntimeProfileError> {
        let doc = serde_json::json!({
            "version": 2,
            "backend_selection_policy_version": 1,
            "runtime_profiles": self.profiles,
        });
        let yaml = serde_yaml::to_string(&doc).map_err(|e| RuntimeProfileError(e.to_string()))?;
        fs::write(path, yaml).map_err(|e| RuntimeProfileError(e.to_string()))
    }
}
