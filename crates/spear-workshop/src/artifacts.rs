//! Path-confined artifact staging and serving (`DATA_DIR/files/<principal_id>/`).

use chrono::Utc;
use sha2::{Digest, Sha256};
use spear_core::domain::{
    AnyOpaqueId, ArtifactId, ChannelId, EventEnvelope, MessageId, OpaqueId, PrincipalId,
    WorkshopEventType, WorkshopId,
};
use spear_store::event_store::WorkshopEventStore;
use spear_store::projection::CanonicalConversationProjection;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const MAX_ARTIFACT_BYTES: usize = 50 * 1024 * 1024; // 50 MiB

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Store error: {0}")]
    Store(#[from] spear_store::event_store::EventStoreError),
    #[error("{0}")]
    Validation(String),
}

#[derive(Debug, Clone)]
pub struct StagedArtifact {
    pub artifact_id: ArtifactId,
    pub storage_path: PathBuf,
    pub sha256: String,
    pub byte_size: usize,
}

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        "upload.bin".to_string()
    } else {
        trimmed.chars().take(180).collect()
    }
}

pub fn stage_artifact_bytes(
    data_dir: &Path,
    store: &WorkshopEventStore,
    workshop_id: &WorkshopId,
    channel_id: &ChannelId,
    message_id: &MessageId,
    principal_id: &PrincipalId,
    kind: &str,
    media_type: &str,
    original_filename: Option<&str>,
    bytes: &[u8],
    source_transport: &str,
    source_unique_id: &str,
) -> Result<StagedArtifact, ArtifactError> {
    if !matches!(kind, "photo" | "document" | "voice") {
        return Err(ArtifactError::Validation(format!(
            "Invalid artifact kind: {kind}"
        )));
    }
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(ArtifactError::Validation(
            "Artifact exceeds MAX_ARTIFACT_BYTES".into(),
        ));
    }
    let principal_dir = data_dir.join("files").join(principal_id.as_str());
    fs::create_dir_all(&principal_dir)?;
    let _ = fs::set_permissions(&principal_dir, fs::Permissions::from_mode(0o711));

    let stamp = Utc::now().format("%Y%m%d_%H%M%S_%6f").to_string();
    let safe_name = sanitize_filename(original_filename.unwrap_or("artifact.bin"));
    let target = principal_dir.join(format!("{stamp}_{safe_name}"));
    fs::write(&target, bytes)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha256 = hex::encode(hasher.finalize());
    let artifact_id = ArtifactId::new();

    let env = EventEnvelope::create(
        WorkshopEventType::ArtifactCreated.as_str(),
        1,
        workshop_id.clone(),
        "artifact",
        AnyOpaqueId::from(&artifact_id),
        Utc::now(),
        serde_json::json!({
            "channel_id": channel_id.as_str(),
            "message_id": message_id.as_str(),
            "created_by_principal_id": principal_id.as_str(),
            "kind": kind,
            "media_type": media_type.to_ascii_lowercase(),
            "byte_size": bytes.len(),
            "content_sha256": sha256,
            "original_filename": original_filename.map(sanitize_filename),
            "storage_path": target.to_string_lossy(),
            "source_transport": source_transport,
            "source_unique_id": source_unique_id,
        }),
        None,
        Some(principal_id.clone()),
        Some(format!(
            "artifact:{}:{source_transport}:{source_unique_id}",
            message_id.as_str()
        )),
        None,
    )
    .map_err(|e| ArtifactError::Validation(e.to_string()))?;

    store.append(&env)?;
    store.project_pending(&CanonicalConversationProjection)?;

    Ok(StagedArtifact {
        artifact_id,
        storage_path: target,
        sha256,
        byte_size: bytes.len(),
    })
}
