//! Metadata validation for protected Spear configuration files.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtectedConfigError {
    #[error("protected config {path} is not a regular file")]
    NotRegularFile { path: String },
    #[error(
        "protected config {path} has unsafe permissions {mode:#04o}; expected no more than {allowed_mode:#04o}"
    )]
    UnsafePermissions {
        path: String,
        mode: u32,
        allowed_mode: u32,
    },
    #[error("protected config {path} is owned by uid {uid}; expected root ownership")]
    NotRootOwned { path: String, uid: u32 },
    #[error("could not stat protected config {path}: {source}")]
    StatFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("protected config {path} does not exist")]
    NotFound { path: String },
}

pub const DEFAULT_MAX_MODE: u32 = 0o600;
pub const BACKENDS_YAML_PROTECTED_PATH: &str = "/etc/spear/backends.yaml";

pub fn max_mode_for_protected_file(path: &Path) -> u32 {
    if path.to_string_lossy() == BACKENDS_YAML_PROTECTED_PATH {
        0o644
    } else {
        DEFAULT_MAX_MODE
    }
}

/// Validate ownership and mode for a protected config file.
///
/// Returns `Ok(true)` when the file exists and passes validation, or `Ok(false)`
/// only when `missing_ok` is true and the file is absent.
pub fn validate_protected_file_metadata(
    path: &Path,
    max_mode: Option<u32>,
    require_root_owner: bool,
    missing_ok: bool,
) -> Result<bool, ProtectedConfigError> {
    let metadata = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if missing_ok {
                return Ok(false);
            }
            return Err(ProtectedConfigError::NotFound {
                path: path.display().to_string(),
            });
        }
        Err(e) => {
            return Err(ProtectedConfigError::StatFailed {
                path: path.display().to_string(),
                source: e,
            });
        }
    };

    if !metadata.is_file() {
        return Err(ProtectedConfigError::NotRegularFile {
            path: path.display().to_string(),
        });
    }

    let mode = metadata.permissions().mode() & 0o7777;
    let allowed_mode = max_mode.unwrap_or_else(|| max_mode_for_protected_file(path));
    if mode & !allowed_mode != 0 {
        return Err(ProtectedConfigError::UnsafePermissions {
            path: path.display().to_string(),
            mode,
            allowed_mode,
        });
    }
    if require_root_owner && metadata.uid() != 0 {
        return Err(ProtectedConfigError::NotRootOwned {
            path: path.display().to_string(),
            uid: metadata.uid(),
        });
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use tempfile::NamedTempFile;

    #[test]
    fn rejects_excessive_permissions() {
        let f = NamedTempFile::new().unwrap();
        fs::set_permissions(f.path(), Permissions::from_mode(0o644)).unwrap();
        let err = validate_protected_file_metadata(f.path(), None, false, false).unwrap_err();
        assert!(matches!(
            err,
            ProtectedConfigError::UnsafePermissions { .. }
        ));

        fs::set_permissions(f.path(), Permissions::from_mode(0o600)).unwrap();
        assert!(validate_protected_file_metadata(f.path(), None, false, false).unwrap());
    }

    #[test]
    fn missing_ok_returns_false() {
        let missing = Path::new("/tmp/spear_nonexistent_protected_config_12345.yaml");
        assert!(!validate_protected_file_metadata(missing, None, false, true).unwrap());
        assert!(matches!(
            validate_protected_file_metadata(missing, None, false, false),
            Err(ProtectedConfigError::NotFound { .. })
        ));
    }
}
