//! Installed backend registry.
//!
//! Machine-capability boundary for local agent backends. Protected installs
//! resolve executable paths from `/etc/spear/backends.yaml` while single-user/dev
//! runs fall back to `*_BIN` and `PATH` unless an explicit override is set.

use crate::protected_config::validate_protected_file_metadata;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_BACKENDS_YAML: &str = "/etc/spear/backends.yaml";
pub const BACKENDS_YAML_ENV: &str = "SPEAR_BACKENDS_YAML";
pub const DEPLOYMENT_MODE_ENV: &str = "SPEAR_DEPLOYMENT_MODE";
pub const SUPPORTED_RUNTIME: &str = "local_process";

pub const SUPPORTED_BACKENDS: &[&str] = &["claude", "codex", "opencode", "goose", "pi"];

#[derive(Debug, Error)]
#[error("{0}")]
pub struct BackendRegistryError(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendRegistryEntry {
    pub id: String,
    pub driver: String,
    pub runtime: String,
    pub command: String,
    pub allowed_models: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawBackendsDoc {
    #[serde(default)]
    default_backend: Option<String>,
    #[serde(default)]
    backends: BTreeMap<String, serde_yaml::Value>,
}

fn protected_deployment() -> bool {
    std::env::var(DEPLOYMENT_MODE_ENV)
        .map(|v| v.trim() == "protected")
        .unwrap_or(false)
}

pub fn backend_registry_path() -> PathBuf {
    if let Ok(override_path) = std::env::var(BACKENDS_YAML_ENV) {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_BACKENDS_YAML)
}

pub fn backend_registry_exists(path: Option<&Path>) -> bool {
    if let Some(p) = path {
        return p.is_file();
    }
    if std::env::var(BACKENDS_YAML_ENV)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return backend_registry_path().is_file();
    }
    if !protected_deployment() {
        return false;
    }
    backend_registry_path().is_file()
}

pub fn backend_registry_required() -> bool {
    std::env::var(BACKENDS_YAML_ENV)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
        || protected_deployment()
}

pub fn backend_registry_is_authoritative() -> bool {
    backend_registry_required() || backend_registry_exists(None)
}

pub fn load_backend_registry(
    path: Option<&Path>,
) -> Result<BTreeMap<String, BackendRegistryEntry>, BackendRegistryError> {
    let explicit_override = path.is_some()
        || std::env::var(BACKENDS_YAML_ENV)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
    let explicit_path = explicit_override || backend_registry_required();
    let registry_path = path
        .map(PathBuf::from)
        .unwrap_or_else(backend_registry_path);

    if !registry_path.is_file() {
        if explicit_path {
            return Err(BackendRegistryError(format!(
                "backend registry {} does not exist",
                registry_path.display()
            )));
        }
        return Ok(BTreeMap::new());
    }

    validate_protected_file_metadata(
        &registry_path,
        Some(0o644),
        protected_deployment() && !explicit_override,
        false,
    )
    .map_err(|e| BackendRegistryError(e.to_string()))?;

    let content = fs::read_to_string(&registry_path).map_err(|e| {
        BackendRegistryError(format!(
            "could not read backend registry {}: {e}",
            registry_path.display()
        ))
    })?;
    let raw: RawBackendsDoc = if content.trim().is_empty() {
        RawBackendsDoc {
            default_backend: None,
            backends: BTreeMap::new(),
        }
    } else {
        serde_yaml::from_str(&content).map_err(|e| {
            BackendRegistryError(format!(
                "backend registry {} is not valid YAML: {e}",
                registry_path.display()
            ))
        })?
    };

    let supported: BTreeSet<&str> = SUPPORTED_BACKENDS.iter().copied().collect();
    let mut entries = BTreeMap::new();
    for (backend_id, value) in raw.backends {
        let backend = backend_id.trim().to_ascii_lowercase();
        if backend.is_empty() {
            return Err(BackendRegistryError(format!(
                "backend registry {}: empty backend id",
                registry_path.display()
            )));
        }
        if !supported.contains(backend.as_str()) {
            return Err(BackendRegistryError(format!(
                "backend registry {}: unsupported backend {backend:?}; valid backends: {}",
                registry_path.display(),
                SUPPORTED_BACKENDS.join(", ")
            )));
        }
        let Some(map) = value.as_mapping() else {
            return Err(BackendRegistryError(format!(
                "backend registry {}: backend {backend:?} must be a mapping",
                registry_path.display()
            )));
        };
        let command = map
            .get("command")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if command.is_empty() {
            return Err(BackendRegistryError(format!(
                "backend registry {}: backend {backend:?} missing command",
                registry_path.display()
            )));
        }
        let driver = map
            .get("driver")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| backend.clone());
        if driver != backend {
            return Err(BackendRegistryError(format!(
                "backend registry {}: backend {backend:?} driver {driver:?} must match backend id",
                registry_path.display()
            )));
        }
        let runtime = map
            .get("runtime")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| SUPPORTED_RUNTIME.to_string());
        if runtime != SUPPORTED_RUNTIME {
            return Err(BackendRegistryError(format!(
                "backend registry {}: backend {backend:?} runtime {runtime:?} is not supported",
                registry_path.display()
            )));
        }
        let mut allowed_models = Vec::new();
        if let Some(models_val) = map.get("allowed_models")
            && !models_val.is_null()
        {
            let Some(seq) = models_val.as_sequence() else {
                return Err(BackendRegistryError(format!(
                    "backend registry {}: backend {backend:?} allowed_models must be a list",
                    registry_path.display()
                )));
            };
            for item in seq {
                let Some(s) = item.as_str() else {
                    return Err(BackendRegistryError(format!(
                        "backend registry {}: backend {backend:?} allowed_models entries must be strings",
                        registry_path.display()
                    )));
                };
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    allowed_models.push(trimmed.to_string());
                }
            }
        }
        entries.insert(
            backend.clone(),
            BackendRegistryEntry {
                id: backend,
                driver,
                runtime,
                command,
                allowed_models,
            },
        );
    }
    Ok(entries)
}

pub fn load_backend_registry_default_backend(
    path: Option<&Path>,
) -> Result<String, BackendRegistryError> {
    let entries = load_backend_registry(path)?;
    let registry_path = path
        .map(PathBuf::from)
        .unwrap_or_else(backend_registry_path);
    let content = fs::read_to_string(&registry_path).map_err(|e| {
        BackendRegistryError(format!(
            "could not read backend registry {}: {e}",
            registry_path.display()
        ))
    })?;
    let raw: RawBackendsDoc = serde_yaml::from_str(&content).map_err(|e| {
        BackendRegistryError(format!(
            "backend registry {} is not valid YAML: {e}",
            registry_path.display()
        ))
    })?;
    let default_backend = raw
        .default_backend
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if default_backend.is_empty() {
        return Ok(String::new());
    }
    if !entries.contains_key(&default_backend) {
        return Err(BackendRegistryError(format!(
            "backend registry {}: default_backend {default_backend:?} has no backend entry",
            registry_path.display()
        )));
    }
    Ok(default_backend)
}

pub fn resolve_default_backend(configured_backend: &str) -> Result<String, BackendRegistryError> {
    let configured = configured_backend.trim().to_ascii_lowercase();
    let registry = if backend_registry_is_authoritative() {
        Some(load_backend_registry(None)?)
    } else {
        None
    };

    if !configured.is_empty() {
        if !SUPPORTED_BACKENDS.contains(&configured.as_str()) {
            return Err(BackendRegistryError(format!(
                "configured default backend {configured:?} is not valid; valid backends: {}",
                SUPPORTED_BACKENDS.join(", ")
            )));
        }
        if let Some(ref reg) = registry
            && !reg.contains_key(&configured)
        {
            let installed: Vec<&str> = reg.keys().map(String::as_str).collect();
            return Err(BackendRegistryError(format!(
                "configured default backend {configured:?} is not installed; installed backends: {}",
                if installed.is_empty() {
                    "<none>".into()
                } else {
                    installed.join(", ")
                }
            )));
        }
        return Ok(configured);
    }

    if let Some(ref reg) = registry {
        let reg_default = load_backend_registry_default_backend(None)?;
        if !reg_default.is_empty() {
            return Ok(reg_default);
        }
        if reg.len() == 1 {
            return Ok(reg.keys().next().unwrap().clone());
        }
        let installed: Vec<&str> = reg.keys().map(String::as_str).collect();
        return Err(BackendRegistryError(format!(
            "DEFAULT_BACKEND is not set and backend registry does not define default_backend; installed backends: {}",
            if installed.is_empty() {
                "<none>".into()
            } else {
                installed.join(", ")
            }
        )));
    }

    Err(BackendRegistryError(
        "DEFAULT_BACKEND is not set and no backend registry is available".into(),
    ))
}

pub fn validate_absolute_executable(
    backend: &str,
    command: &str,
    source: &str,
) -> Result<String, BackendRegistryError> {
    let path = Path::new(command);
    if !path.is_absolute() {
        return Err(BackendRegistryError(format!(
            "{source} for backend {backend:?} is not absolute: {command:?}"
        )));
    }
    if !path.is_file() {
        return Err(BackendRegistryError(format!(
            "{source} for backend {backend:?} is not a file: {command:?}"
        )));
    }
    let meta = fs::metadata(path).map_err(|e| {
        BackendRegistryError(format!(
            "could not stat {source} for backend {backend:?} ({command:?}): {e}"
        ))
    })?;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o111 == 0 {
        return Err(BackendRegistryError(format!(
            "{source} for backend {backend:?} is not executable: {command:?}"
        )));
    }
    if mode & 0o022 != 0 {
        return Err(BackendRegistryError(format!(
            "{source} for backend {backend:?} has group/other write permissions ({mode:#04o}): {command:?}"
        )));
    }
    Ok(command.to_string())
}

fn find_in_path_executable(name: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file()
            && let Ok(meta) = fs::metadata(&candidate)
            && meta.permissions().mode() & 0o111 != 0
        {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

pub fn backend_env_var(backend: &str) -> Option<&'static str> {
    match backend {
        "claude" => Some("CLAUDE_BIN"),
        "codex" => Some("CODEX_BIN"),
        "opencode" => Some("OPENCODE_BIN"),
        "goose" => Some("GOOSE_BIN"),
        "pi" => Some("PI_BIN"),
        _ => None,
    }
}

pub fn resolve_backend_command(
    backend: &str,
    allow_bare_fallback: bool,
) -> Result<String, BackendRegistryError> {
    let backend = backend.trim().to_ascii_lowercase();
    if backend_registry_is_authoritative() {
        let reg = load_backend_registry(None)?;
        let Some(entry) = reg.get(&backend) else {
            return Err(BackendRegistryError(format!(
                "backend {backend:?} is not registered in {}",
                backend_registry_path().display()
            )));
        };
        return validate_absolute_executable(&backend, &entry.command, "backend registry command");
    }

    if let Some(env_var) = backend_env_var(&backend)
        && let Ok(val) = std::env::var(env_var)
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return validate_absolute_executable(&backend, trimmed, env_var);
        }
    }

    if let Some(found) = find_in_path_executable(&backend) {
        return validate_absolute_executable(&backend, &found, "PATH");
    }

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let candidates: Vec<PathBuf> = [
        home.as_ref().map(|h| h.join(".local/bin").join(&backend)),
        Some(PathBuf::from("/opt/homebrew/bin").join(&backend)),
        Some(PathBuf::from("/usr/local/bin").join(&backend)),
    ]
    .into_iter()
    .flatten()
    .collect();

    for cand in candidates {
        if cand.is_file() {
            return validate_absolute_executable(
                &backend,
                &cand.to_string_lossy(),
                "standard install path",
            );
        }
    }

    if allow_bare_fallback {
        return Ok(backend);
    }

    Err(BackendRegistryError(format!(
        "could not locate executable for backend {backend:?}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use tempfile::NamedTempFile;

    #[test]
    fn loads_valid_registry_and_rejects_bad_permissions() {
        let f = NamedTempFile::new().unwrap();
        fs::write(
            f.path(),
            "version: 1\ndefault_backend: claude\nbackends:\n  claude:\n    driver: claude\n    runtime: local_process\n    command: /usr/bin/env\n    allowed_models:\n      - sonnet\n",
        )
        .unwrap();
        fs::set_permissions(f.path(), Permissions::from_mode(0o644)).unwrap();

        let entries = load_backend_registry(Some(f.path())).unwrap();
        assert_eq!(
            entries.get("claude").unwrap().allowed_models,
            vec!["sonnet"]
        );
        assert_eq!(
            load_backend_registry_default_backend(Some(f.path())).unwrap(),
            "claude"
        );
    }
}
