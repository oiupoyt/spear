//! Safe online SQLite + directory backup for `DATA_DIR/memory/` with retention pruning.

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use rusqlite::{Connection, OpenFlags, backup::Backup};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;
use thiserror::Error;

pub const RETENTION_SNAPSHOTS: usize = 7;
pub const MIN_SNAPSHOT_AGE_HOURS: i64 = 20;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

fn copy_dir_safe(src: &Path, dst: &Path) -> Result<(), BackupError> {
    fs::create_dir_all(dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with("-wal")
            || name_str.ends_with("-shm")
            || name_str.ends_with("-journal")
        {
            continue;
        }
        let target = dst.join(&name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_safe(&path, &target)?;
        } else if meta.is_file() {
            if name_str.ends_with(".db")
                || name_str.ends_with(".sqlite")
                || name_str.ends_with(".sqlite3")
            {
                let src_conn = Connection::open_with_flags(
                    &path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
                )?;
                let mut dst_conn = Connection::open(&target)?;
                let backup = Backup::new(&src_conn, &mut dst_conn)?;
                backup.run_to_completion(100, StdDuration::from_millis(10), None)?;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
            } else {
                fs::copy(&path, &target)?;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(())
}

pub fn run_memory_backup(data_dir: &Path) -> Result<Option<PathBuf>, BackupError> {
    let src_dir = data_dir.join("memory");
    if !src_dir.is_dir() {
        return Ok(None);
    }
    let backup_root = data_dir.join("backups/memory");
    fs::create_dir_all(&backup_root)?;
    fs::set_permissions(&backup_root, fs::Permissions::from_mode(0o700))?;

    let now = Utc::now();
    let stamp = now.format("%Y%m%d_%H%M%S").to_string();
    let partial = backup_root.join(format!(".partial-{stamp}"));
    let final_dir = backup_root.join(&stamp);
    if partial.exists() {
        let _ = fs::remove_dir_all(&partial);
    }
    copy_dir_safe(&src_dir, &partial)?;
    if final_dir.exists() {
        let _ = fs::remove_dir_all(&final_dir);
    }
    fs::rename(&partial, &final_dir)?;

    prune_old_snapshots(&backup_root, now)?;
    Ok(Some(final_dir))
}

fn parse_snapshot_ts(name: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(name, "%Y%m%d_%H%M%S")
        .ok()
        .map(|ndt| ndt.and_utc())
}

fn prune_old_snapshots(backup_root: &Path, now: DateTime<Utc>) -> Result<(), BackupError> {
    let mut dirs: Vec<(DateTime<Utc>, PathBuf)> = fs::read_dir(backup_root)?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            if !p.is_dir() {
                return None;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                return None;
            }
            parse_snapshot_ts(&name).map(|ts| (ts, p))
        })
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    if dirs.len() <= RETENTION_SNAPSHOTS {
        return Ok(());
    }
    let min_age = Duration::hours(MIN_SNAPSHOT_AGE_HOURS);
    for (ts, path) in dirs.into_iter().skip(RETENTION_SNAPSHOTS) {
        if now - ts >= min_age {
            let _ = fs::remove_dir_all(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vector_store::MemoryStore;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    #[tokio::test]
    async fn backs_up_memory_directory_and_sqlite() {
        let dir = TempDir::new().unwrap();
        let store = MemoryStore::open(dir.path(), None).unwrap();
        let _ = store
            .add_structured(
                "u1",
                "Backup test memory",
                "fact",
                "explicit",
                "user",
                0.9,
                "global",
                "operator",
                None,
                &[],
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        let snap = run_memory_backup(dir.path()).unwrap().unwrap();
        assert!(snap.join("spear_vectors.db").is_file());
    }
}
