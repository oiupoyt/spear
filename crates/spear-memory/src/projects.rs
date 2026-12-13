//! Memory project registry layering (`memory-projects.yaml` + DB registry) and longest-prefix matching.

use regex::Regex;
use spear_core::config::MemoryProjectConfig;
use spear_store::sessions::{DbMemoryProject, SessionStore};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;

static PROJECT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").unwrap());

#[derive(Debug, Error)]
#[error("{0}")]
pub struct MemoryProjectError(pub String);

pub fn validate_project_id(id: &str) -> Result<String, MemoryProjectError> {
    let trimmed = id.trim();
    if !PROJECT_ID_RE.is_match(trimmed) {
        return Err(MemoryProjectError(format!(
            "Invalid memory project_id {trimmed:?}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn merged_registry(
    yaml_projects: &BTreeMap<String, MemoryProjectConfig>,
    db_projects: &[DbMemoryProject],
) -> BTreeMap<String, MemoryProjectConfig> {
    let mut merged = yaml_projects.clone();
    let mut claimed_roots: BTreeSet<PathBuf> = yaml_projects
        .values()
        .flat_map(|p| p.workspace_roots.iter().cloned())
        .collect();

    for dbp in db_projects {
        if merged.contains_key(&dbp.project_id) {
            continue;
        }
        let root = fs::canonicalize(&dbp.workspace_root)
            .unwrap_or_else(|_| PathBuf::from(&dbp.workspace_root));
        if claimed_roots.contains(&root) {
            continue;
        }
        claimed_roots.insert(root.clone());
        merged.insert(
            dbp.project_id.clone(),
            MemoryProjectConfig {
                project_id: dbp.project_id.clone(),
                display_name: dbp.display_name.clone(),
                workspace_roots: vec![root],
                memory_enabled: dbp.memory_enabled,
                default_scope_for_new_facts: dbp
                    .default_scope_for_new_facts
                    .clone()
                    .unwrap_or_else(|| "project".into()),
            },
        );
    }
    merged
}

/// Longest-prefix match against resolved `cwd` (active even when memory is disabled).
pub fn detect_active_memory_project<'a>(
    cwd: &Path,
    projects: &'a BTreeMap<String, MemoryProjectConfig>,
) -> Option<&'a MemoryProjectConfig> {
    let resolved_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut best: Option<(usize, &MemoryProjectConfig)> = None;
    for proj in projects.values() {
        for root in &proj.workspace_roots {
            let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            if resolved_cwd.starts_with(&resolved_root) {
                let depth = resolved_root.components().count();
                if best.is_none_or(|(best_d, _)| depth > best_d) {
                    best = Some((depth, proj));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

pub fn register_workspace_memory_project(
    sessions: &SessionStore,
    project_id: &str,
    display_name: &str,
    workspace_root: &Path,
    created_by: i64,
    default_scope: Option<&str>,
) -> Result<(), MemoryProjectError> {
    let pid = validate_project_id(project_id)?;
    let resolved = fs::canonicalize(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf())
        .to_string_lossy()
        .into_owned();
    sessions
        .register_memory_project(&DbMemoryProject {
            project_id: pid,
            display_name: display_name.trim().to_string(),
            workspace_root: resolved,
            memory_enabled: true,
            default_scope_for_new_facts: default_scope.map(str::to_string),
            created_by,
        })
        .map_err(|e| MemoryProjectError(e.to_string()))
}

pub fn unregister_workspace_memory_project(
    sessions: &SessionStore,
    project_id: &str,
) -> Result<bool, MemoryProjectError> {
    sessions
        .unregister_memory_project(project_id)
        .map_err(|e| MemoryProjectError(e.to_string()))
}
