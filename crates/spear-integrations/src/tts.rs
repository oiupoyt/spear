//! Pure Rust TTS wrapper invoking standalone `piper` binary + `ffmpeg` (zero Python runtime).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tempfile::tempdir;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::info;

pub const DEFAULT_VOICE: &str = "cori";

pub const VOICES: &[(&str, &str)] = &[
    ("cori", "Cori (F, British)"),
    ("alba", "Alba (F, British)"),
    ("jenny", "Jenny (F, British)"),
    ("alan", "Alan (M, British)"),
    ("amy", "Amy (F, American)"),
    ("lessac", "Lessac (F, American)"),
    ("ryan", "Ryan (M, American)"),
    ("joe", "Joe (M, American)"),
];

pub fn voice_model_name(voice: &str) -> Option<&'static str> {
    match voice {
        "cori" => Some("en_GB-cori-medium"),
        "alba" => Some("en_GB-alba-medium"),
        "jenny" => Some("en_GB-jenny_dioco-medium"),
        "alan" => Some("en_GB-alan-medium"),
        "amy" => Some("en_US-amy-medium"),
        "lessac" => Some("en_US-lessac-medium"),
        "ryan" => Some("en_US-ryan-medium"),
        "joe" => Some("en_US-joe-medium"),
        _ => None,
    }
}

#[derive(Debug, Error)]
pub enum TTSError {
    #[error("{0}")]
    Failed(String),
}

pub async fn synthesize_speech(
    text: &str,
    model_dir: &Path,
    voice: &str,
) -> Result<Vec<u8>, TTSError> {
    if text.trim().is_empty() {
        return Err(TTSError::Failed("No text to synthesize".into()));
    }
    let Some(model_name) = voice_model_name(voice) else {
        let valid: Vec<&str> = VOICES.iter().map(|(k, _)| *k).collect();
        return Err(TTSError::Failed(format!(
            "Unknown voice: {voice}. Choose from: {}",
            valid.join(", ")
        )));
    };
    let model_path = model_dir.join(format!("{model_name}.onnx"));
    if !model_path.exists() {
        return Err(TTSError::Failed(format!(
            "Piper model not found at {}. Download with: make tts-model",
            model_path.display()
        )));
    }

    let tmp = tempdir().map_err(|e| TTSError::Failed(e.to_string()))?;
    let wav_path = tmp.path().join("speech.wav");
    let ogg_path = tmp.path().join("speech.ogg");

    let piper_bin = std::env::var("SPEAR_PIPER_BIN").unwrap_or_else(|_| "piper".into());
    let mut piper_child = Command::new(&piper_bin)
        .args([
            "--model",
            &model_path.to_string_lossy(),
            "--output_file",
            &wav_path.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TTSError::Failed(
                    "piper CLI not found. Install the standalone piper binary in PATH (or set SPEAR_PIPER_BIN)".into(),
                )
            } else {
                TTSError::Failed(format!("failed spawning piper: {e}"))
            }
        })?;

    if let Some(mut stdin) = piper_child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .await
            .map_err(|e| TTSError::Failed(e.to_string()))?;
        let _ = stdin.shutdown().await;
    }

    let piper_out = timeout(Duration::from_secs(120), piper_child.wait_with_output())
        .await
        .map_err(|_| TTSError::Failed("Piper TTS timed out after 120 seconds".into()))?
        .map_err(|e| TTSError::Failed(e.to_string()))?;
    if !piper_out.status.success() {
        let err = String::from_utf8_lossy(&piper_out.stderr);
        let clipped: String = err.trim().chars().take(200).collect();
        return Err(TTSError::Failed(format!(
            "Piper failed (exit {:?}): {clipped}",
            piper_out.status.code()
        )));
    }

    let ffmpeg_child = Command::new("ffmpeg")
        .args([
            "-i",
            &wav_path.to_string_lossy(),
            "-c:a",
            "libopus",
            "-f",
            "ogg",
            "-y",
            &ogg_path.to_string_lossy(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TTSError::Failed("ffmpeg not found. Install with: brew install ffmpeg".into())
            } else {
                TTSError::Failed(format!("failed spawning ffmpeg: {e}"))
            }
        })?;
    let ff_out = timeout(Duration::from_secs(30), ffmpeg_child.wait_with_output())
        .await
        .map_err(|_| TTSError::Failed("ffmpeg timed out after 30 seconds".into()))?
        .map_err(|e| TTSError::Failed(e.to_string()))?;
    if !ff_out.status.success() {
        let err = String::from_utf8_lossy(&ff_out.stderr);
        let clipped: String = err.trim().chars().take(200).collect();
        return Err(TTSError::Failed(format!(
            "ffmpeg failed (exit {:?}): {clipped}",
            ff_out.status.code()
        )));
    }

    let bytes = tokio::fs::read(&ogg_path)
        .await
        .map_err(|e| TTSError::Failed(e.to_string()))?;
    info!(
        "Synthesized {} chars -> {} bytes OGG ({})",
        text.len(),
        bytes.len(),
        voice
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validates_empty_text_unknown_voice_and_missing_model() {
        let dir = tempdir().unwrap();
        assert!(
            synthesize_speech("   ", dir.path(), DEFAULT_VOICE)
                .await
                .is_err()
        );
        assert!(
            synthesize_speech("hi", dir.path(), "unknown")
                .await
                .is_err()
        );
        let err = synthesize_speech("hi", dir.path(), DEFAULT_VOICE)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Piper model not found"));
    }
}
