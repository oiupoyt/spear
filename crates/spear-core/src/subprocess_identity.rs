//! Cross-user subprocess launch mechanics for protected agent runtimes.

use std::path::Path;

/// Wrap a command to execute as `target_user` inside `working_directory` via `sudo -D`.
pub fn wrap_command_for_target_user(
    command: &[String],
    target_user: &str,
    working_directory: &Path,
    preserve_env: &[&str],
) -> Vec<String> {
    let mut wrapped = vec![
        "sudo".to_string(),
        "-H".to_string(),
        "-D".to_string(),
        working_directory.to_string_lossy().into_owned(),
        "-u".to_string(),
        target_user.to_string(),
    ];
    if !preserve_env.is_empty() {
        wrapped.push(format!("--preserve-env={}", preserve_env.join(",")));
    }
    wrapped.push("--".to_string());
    wrapped.extend(command.iter().cloned());
    wrapped
}

/// Return a pre-exec cwd only when no cross-user transition is needed.
pub fn subprocess_spawn_cwd<'a>(
    working_directory: &'a Path,
    target_user: Option<&str>,
) -> Option<&'a Path> {
    if target_user.is_some() {
        None
    } else {
        Some(working_directory)
    }
}
