//! Voice message transcription using local `ffmpeg` + `whisper-cli`.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tempfile::tempdir;
use thiserror::Error;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::{info, warn};

const TOOL_TIMEOUT_SECS: u64 = 30;
const MACOS_TASKPOLICY: &str = "/usr/sbin/taskpolicy";

#[derive(Debug, Error)]
pub enum TranscriptionError {
    #[error("{0}")]
    Failed(String),
}

pub async fn transcribe_voice(
    audio_data: &[u8],
    model_path: &Path,
) -> Result<String, TranscriptionError> {
    if !model_path.exists() {
        return Err(TranscriptionError::Failed(format!(
            "Whisper model not found at {}. Download with: make models/ggml-base.en.bin",
            model_path.display()
        )));
    }

    let tmp = tempdir().map_err(|e| TranscriptionError::Failed(e.to_string()))?;
    let ogg_path = tmp.path().join("voice.oga");
    let wav_path = tmp.path().join("voice.wav");
    tokio::fs::write(&ogg_path, audio_data)
        .await
        .map_err(|e| TranscriptionError::Failed(e.to_string()))?;

    run_tool(
        "ffmpeg",
        &[
            "-i",
            &ogg_path.to_string_lossy(),
            "-ar",
            "16000",
            "-ac",
            "1",
            "-f",
            "wav",
            &wav_path.to_string_lossy(),
        ],
    )
    .await?;

    let mut whisper_args: Vec<String> = Vec::new();
    if cfg!(target_os = "macos") {
        whisper_args.push("--no-gpu".into());
    }
    whisper_args.extend([
        "--model".into(),
        model_path.to_string_lossy().into_owned(),
        "--file".into(),
        wav_path.to_string_lossy().into_owned(),
        "--no-prints".into(),
        "--no-timestamps".into(),
        "--language".into(),
        "en".into(),
    ]);
    let arg_refs: Vec<&str> = whisper_args.iter().map(|s| s.as_str()).collect();
    let stdout = run_tool("whisper-cli", &arg_refs).await?;
    let transcript = stdout.trim().to_string();
    info!(
        "Transcribed {} bytes of audio -> {} chars",
        audio_data.len(),
        transcript.len()
    );
    Ok(transcript)
}

async fn run_tool(bin: &str, args: &[&str]) -> Result<String, TranscriptionError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            let pkg = if bin.contains("whisper") {
                "whisper-cpp"
            } else {
                bin
            };
            TranscriptionError::Failed(format!("{bin} not found. Install with: brew install {pkg}"))
        } else {
            TranscriptionError::Failed(format!("failed spawning {bin}: {e}"))
        }
    })?;

    if bin == "whisper-cli"
        && cfg!(target_os = "macos")
        && let Some(pid) = child.id()
    {
        let _ = remove_macos_background_policy(pid).await;
    }

    let output = timeout(
        Duration::from_secs(TOOL_TIMEOUT_SECS),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| {
        TranscriptionError::Failed(format!("{bin} timed out after {TOOL_TIMEOUT_SECS} seconds"))
    })?
    .map_err(|e| TranscriptionError::Failed(format!("{bin} wait failed: {e}")))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let clipped: String = err.trim().chars().take(200).collect();
        return Err(TranscriptionError::Failed(format!(
            "{bin} failed (exit {:?}): {clipped}",
            output.status.code()
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn remove_macos_background_policy(pid: u32) -> Result<(), ()> {
    let Ok(child) = Command::new(MACOS_TASKPOLICY)
        .args(["-B", "-p", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    else {
        warn!("Could not adjust Whisper scheduling: taskpolicy missing");
        return Err(());
    };
    let _ = timeout(Duration::from_secs(5), child.wait_with_output()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_whisper_model_errors_cleanly() {
        let dir = tempdir().unwrap();
        let err = transcribe_voice(b"ogg", &dir.path().join("missing.bin"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Whisper model not found"));
    }
}
