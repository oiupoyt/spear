//! Platform-specific named access for private Spear runtime files.

use std::io;
use std::path::Path;
use std::process::Command;

fn run_acl_command(cmd: &[String], action: &str) -> io::Result<()> {
    let Some((bin, args)) = cmd.split_first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    };
    let out = Command::new(bin).args(args).output()?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if detail.is_empty() {
            format!("exit status {}", out.status)
        } else {
            detail
        };
        return Err(io::Error::other(format!("{action}: {msg}")));
    }
    Ok(())
}

fn find_in_path(binary: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

fn grant_command(path: &Path, reader_user: &str, directory: bool) -> io::Result<Vec<String>> {
    let path_str = path.to_string_lossy().into_owned();
    if cfg!(target_os = "macos") {
        let permissions = if directory {
            "list,search,readattr,readextattr,readsecurity"
        } else {
            "read,readattr,readextattr,readsecurity"
        };
        Ok(vec![
            "/bin/chmod".into(),
            "+a".into(),
            format!("user:{reader_user} allow {permissions}"),
            path_str,
        ])
    } else if cfg!(target_os = "linux") {
        let setfacl = find_in_path("setfacl").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "setfacl is required for isolated named-file access on Linux",
            )
        })?;
        let permissions = if directory { "r-x" } else { "r--" };
        Ok(vec![
            setfacl,
            "-m".into(),
            format!("u:{reader_user}:{permissions}"),
            path_str,
        ])
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "isolated named-file access is unsupported on this platform",
        ))
    }
}

pub fn grant_named_read_access(path: &Path, reader_user: &str, directory: bool) -> io::Result<()> {
    let cmd = grant_command(path, reader_user, directory)?;
    run_acl_command(
        &cmd,
        &format!(
            "could not grant access to {reader_user} for {}",
            path.display()
        ),
    )
}

pub fn replace_named_read_access(
    path: &Path,
    reader_user: Option<&str>,
    directory: bool,
) -> io::Result<()> {
    let path_str = path.to_string_lossy().into_owned();
    let clear_command: Vec<String> = if cfg!(target_os = "macos") {
        vec!["/bin/chmod".into(), "-N".into(), path_str]
    } else if cfg!(target_os = "linux") {
        let setfacl = find_in_path("setfacl").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "setfacl is required for isolated named-file access on Linux",
            )
        })?;
        if directory {
            vec![setfacl, "-b".into(), "-k".into(), path_str]
        } else {
            vec![setfacl, "-b".into(), path_str]
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "isolated named-file access is unsupported on this platform",
        ));
    };

    run_acl_command(
        &clear_command,
        &format!("could not clear stale access for {}", path.display()),
    )?;
    if let Some(reader) = reader_user.filter(|r| !r.is_empty()) {
        grant_named_read_access(path, reader, directory)?;
    }
    Ok(())
}

pub fn replace_named_inherited_read_access(path: &Path, reader_user: &str) -> io::Result<()> {
    if reader_user.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reader_user must be non-empty",
        ));
    }
    let path_str = path.to_string_lossy().into_owned();
    let (clear_command, grant_commands): (Vec<String>, Vec<Vec<String>>) = if cfg!(
        target_os = "macos"
    ) {
        (
            vec!["/bin/chmod".into(), "-N".into(), path_str.clone()],
            vec![
                vec![
                    "/bin/chmod".into(),
                    "+a#".into(),
                    "0".into(),
                    format!(
                        "user:{reader_user} allow list,search,readattr,readextattr,readsecurity,directory_inherit"
                    ),
                    path_str.clone(),
                ],
                vec![
                    "/bin/chmod".into(),
                    "+a#".into(),
                    "1".into(),
                    format!(
                        "user:{reader_user} allow read,readattr,readextattr,readsecurity,file_inherit,directory_inherit"
                    ),
                    path_str,
                ],
            ],
        )
    } else if cfg!(target_os = "linux") {
        let setfacl = find_in_path("setfacl").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "setfacl is required for isolated named-file access on Linux",
            )
        })?;
        (
            vec![setfacl.clone(), "-b".into(), "-k".into(), path_str.clone()],
            vec![vec![
                setfacl,
                "-m".into(),
                format!("u:{reader_user}:r-x,d:u:{reader_user}:r-x"),
                path_str,
            ]],
        )
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "isolated named-file access is unsupported on this platform",
        ));
    };

    run_acl_command(
        &clear_command,
        &format!("could not clear stale access for {}", path.display()),
    )?;
    for cmd in grant_commands {
        run_acl_command(
            &cmd,
            &format!(
                "could not grant inherited access to {reader_user} for {}",
                path.display()
            ),
        )?;
    }
    Ok(())
}
