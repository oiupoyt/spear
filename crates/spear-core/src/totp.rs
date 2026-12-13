//! TOTP verification and rate-limiting for Spear session authentication.

use crate::protected_config::validate_protected_file_metadata;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const TOTP_SECRET_PATH: &str = "/etc/spear/totp.secret";
pub const TOTP_ATTEMPTS_PATH: &str = "/etc/spear/totp.attempts";
const ATTEMPTS_VERSION: u32 = 2;
const LEGACY_PRINCIPAL: &str = "*";

static TOTP_STATE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static TOTP_IS_CONFIGURED_CACHE: LazyLock<Mutex<bool>> = LazyLock::new(|| Mutex::new(false));

#[derive(Debug, Error)]
#[error("{0}")]
pub struct TotpStateError(pub String);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttemptRecord {
    pub failures: u32,
    pub lockout_until: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttemptsDocument {
    pub version: u32,
    pub principals: BTreeMap<String, AttemptRecord>,
}

impl Default for AttemptsDocument {
    fn default() -> Self {
        Self {
            version: ATTEMPTS_VERSION,
            principals: BTreeMap::new(),
        }
    }
}

pub fn generate_base32_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::rng().fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

pub fn decode_base32_secret(secret: &str) -> Result<Vec<u8>, TotpStateError> {
    let cleaned = secret.trim().trim_end_matches('=').to_ascii_uppercase();
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| TotpStateError("Protected TOTP secret is invalid".into()))
}

pub fn totp_at(secret: &str, unix_seconds: u64, period: u64) -> Result<String, TotpStateError> {
    let key = decode_base32_secret(secret)?;
    let counter = (unix_seconds / period).to_be_bytes();
    let mut mac = <Hmac<Sha1>>::new_from_slice(&key)
        .map_err(|_| TotpStateError("Protected TOTP secret is invalid".into()))?;
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let code = bin % 1_000_000;
    Ok(format!("{code:06}"))
}

pub fn verify_totp_code(
    secret: &str,
    code: &str,
    now_unix: u64,
    valid_window: i64,
) -> Result<bool, TotpStateError> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let period = 30i64;
    for offset in -valid_window..=valid_window {
        let ts = (now_unix as i64).saturating_add(offset * period);
        if ts >= 0 {
            let expected = totp_at(secret, ts as u64, 30)?;
            if subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), trimmed.as_bytes()).into() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn provisioning_uri(secret: &str, account_name: &str, issuer: &str) -> String {
    format!("otpauth://totp/{issuer}:{account_name}?secret={secret}&issuer={issuer}")
}

pub fn render_qr_ascii(uri: &str) -> Result<String, TotpStateError> {
    let code = qrcode::QrCode::new(uri.as_bytes())
        .map_err(|e| TotpStateError(format!("QR generation failed: {e}")))?;
    Ok(code
        .render::<char>()
        .quiet_zone(true)
        .module_dimensions(2, 1)
        .build())
}

pub fn normalize_attempts(value: &serde_json::Value) -> Result<AttemptsDocument, TotpStateError> {
    let Some(obj) = value.as_object() else {
        return Err(TotpStateError(
            "TOTP attempt state must be a JSON object".into(),
        ));
    };
    if !obj.contains_key("version")
        && (obj.contains_key("failures") || obj.contains_key("lockout_until"))
    {
        let rec = validate_attempt_record(value)?;
        let mut principals = BTreeMap::new();
        principals.insert(LEGACY_PRINCIPAL.to_string(), rec);
        return Ok(AttemptsDocument {
            version: ATTEMPTS_VERSION,
            principals,
        });
    }
    let version = obj.get("version").and_then(|v| v.as_u64()).ok_or_else(|| {
        TotpStateError("TOTP attempt state has an unsupported schema version".into())
    })?;
    if version != u64::from(ATTEMPTS_VERSION) {
        return Err(TotpStateError(
            "TOTP attempt state has an unsupported schema version".into(),
        ));
    }
    let Some(principals_val) = obj.get("principals").and_then(|v| v.as_object()) else {
        return Err(TotpStateError(
            "TOTP attempt state is missing its principals mapping".into(),
        ));
    };
    let mut normalized = BTreeMap::new();
    for (k, v) in principals_val {
        if k.is_empty() {
            return Err(TotpStateError(
                "TOTP attempt state contains an invalid principal key".into(),
            ));
        }
        normalized.insert(k.clone(), validate_attempt_record(v)?);
    }
    Ok(AttemptsDocument {
        version: ATTEMPTS_VERSION,
        principals: normalized,
    })
}

fn validate_attempt_record(val: &serde_json::Value) -> Result<AttemptRecord, TotpStateError> {
    let Some(obj) = val.as_object() else {
        return Err(TotpStateError(
            "TOTP attempt state contains a non-object principal record".into(),
        ));
    };
    let failures = obj
        .get("failures")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| {
            TotpStateError("TOTP attempt state contains an invalid failure count".into())
        })?;
    let lockout_until = obj
        .get("lockout_until")
        .and_then(|v| v.as_f64())
        .filter(|f| f.is_finite() && *f >= 0.0)
        .ok_or_else(|| {
            TotpStateError("TOTP attempt state contains an invalid lockout timestamp".into())
        })?;
    Ok(AttemptRecord {
        failures,
        lockout_until,
    })
}

fn totp_files_present() -> Result<(bool, bool), TotpStateError> {
    let check = |p: &str| -> Result<bool, TotpStateError> {
        validate_protected_file_metadata(Path::new(p), None, true, true)
            .map_err(|e| TotpStateError(e.to_string()))
    };
    Ok((check(TOTP_SECRET_PATH)?, check(TOTP_ATTEMPTS_PATH)?))
}

fn read_secret_via_sudo() -> Result<String, TotpStateError> {
    validate_protected_file_metadata(Path::new(TOTP_SECRET_PATH), None, true, false)
        .map_err(|e| TotpStateError(e.to_string()))?;
    let out = Command::new("sudo")
        .args(["-n", "cat", TOTP_SECRET_PATH])
        .output()
        .map_err(|_| TotpStateError("Could not read the protected TOTP secret".into()))?;
    if !out.status.success() {
        return Err(TotpStateError(format!(
            "Protected TOTP secret read failed with exit status {}",
            out.status
        )));
    }
    let secret = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if secret.is_empty() {
        return Err(TotpStateError("Protected TOTP secret is empty".into()));
    }
    let _ = totp_at(&secret, 0, 30)?;
    Ok(secret)
}

fn read_attempts_via_sudo() -> Result<AttemptsDocument, TotpStateError> {
    validate_protected_file_metadata(Path::new(TOTP_ATTEMPTS_PATH), None, true, false)
        .map_err(|e| TotpStateError(e.to_string()))?;
    let out = Command::new("sudo")
        .args(["-n", "cat", TOTP_ATTEMPTS_PATH])
        .output()
        .map_err(|_| TotpStateError("Could not read protected TOTP attempt state".into()))?;
    if !out.status.success() {
        return Err(TotpStateError(format!(
            "Protected TOTP attempt-state read failed with exit status {}",
            out.status
        )));
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    if raw.trim().is_empty() {
        return Err(TotpStateError(
            "Protected TOTP attempt state is empty".into(),
        ));
    }
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|_| TotpStateError("Protected TOTP attempt state is not valid JSON".into()))?;
    normalize_attempts(&val)
}

fn write_attempts_via_sudo(doc: &AttemptsDocument) -> Result<(), TotpStateError> {
    validate_protected_file_metadata(Path::new(TOTP_ATTEMPTS_PATH), None, true, false)
        .map_err(|e| TotpStateError(e.to_string()))?;
    let json = serde_json::to_string(doc)
        .map_err(|e| TotpStateError(format!("serialize attempts failed: {e}")))?;
    let mut child = Command::new("sudo")
        .args(["-n", "tee", TOTP_ATTEMPTS_PATH])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| TotpStateError("Could not write protected TOTP attempt state".into()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(json.as_bytes())
            .map_err(|_| TotpStateError("Could not write protected TOTP attempt state".into()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|_| TotpStateError("Could not write protected TOTP attempt state".into()))?;
    if !out.status.success() {
        return Err(TotpStateError(format!(
            "Protected TOTP attempt-state write failed with exit status {}",
            out.status
        )));
    }
    Ok(())
}

pub fn is_totp_configured() -> Result<bool, TotpStateError> {
    let _guard = TOTP_STATE_LOCK.lock().unwrap();
    {
        let cached = TOTP_IS_CONFIGURED_CACHE.lock().unwrap();
        if *cached {
            return Ok(true);
        }
    }
    let (has_secret, has_attempts) = totp_files_present()?;
    if !has_secret && !has_attempts {
        return Ok(false);
    }
    if !has_secret || !has_attempts {
        return Err(TotpStateError(
            "Partial TOTP state detected; run `spear totp setup` or `spear totp reset`".into(),
        ));
    }
    let _ = read_secret_via_sudo()?;
    let _ = read_attempts_via_sudo()?;
    *TOTP_IS_CONFIGURED_CACHE.lock().unwrap() = true;
    Ok(true)
}

pub fn verify_code_for_principal(
    code: &str,
    principal_id: i64,
    lockout_attempts: u32,
    lockout_minutes: u32,
) -> Result<(bool, Option<String>), TotpStateError> {
    if principal_id <= 0 {
        return Err(TotpStateError(
            "principal_id must be a positive Telegram user ID".into(),
        ));
    }
    let _guard = TOTP_STATE_LOCK.lock().unwrap();
    let secret = read_secret_via_sudo()?;
    let mut state = read_attempts_via_sudo()?;
    let key = principal_id.to_string();
    let mut rec = state
        .principals
        .get(&key)
        .or_else(|| state.principals.get(LEGACY_PRINCIPAL))
        .cloned()
        .unwrap_or(AttemptRecord {
            failures: 0,
            lockout_until: 0.0,
        });

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();

    if rec.lockout_until > now {
        let remaining = ((rec.lockout_until - now).ceil() as u64).max(1);
        return Ok((
            false,
            Some(format!(
                "Too many failed TOTP attempts. Try again in {remaining}s."
            )),
        ));
    }

    if verify_totp_code(&secret, code, now as u64, 1)? {
        rec.failures = 0;
        rec.lockout_until = 0.0;
        state.principals.insert(key, rec);
        write_attempts_via_sudo(&state)?;
        return Ok((true, None));
    }

    rec.failures = rec.failures.saturating_add(1);
    let msg = if rec.failures >= lockout_attempts {
        rec.lockout_until = now + f64::from(lockout_minutes) * 60.0;
        rec.failures = 0;
        format!("Invalid code. Locked out for {lockout_minutes} minutes.")
    } else {
        let remaining = lockout_attempts - rec.failures;
        format!("Invalid code. {remaining} attempt(s) remaining before lockout.")
    };
    state.principals.insert(key, rec);
    write_attempts_via_sudo(&state)?;
    Ok((false, Some(msg)))
}

/// Write root-owned TOTP files directly (must run as root).
pub fn write_setup_files(secret: &str) -> Result<(), TotpStateError> {
    fs::create_dir_all("/etc/spear")
        .map_err(|e| TotpStateError(format!("create /etc/spear failed: {e}")))?;
    fs::set_permissions("/etc/spear", fs::Permissions::from_mode(0o755))
        .map_err(|e| TotpStateError(format!("chmod /etc/spear failed: {e}")))?;
    fs::write(TOTP_SECRET_PATH, format!("{secret}\n"))
        .map_err(|e| TotpStateError(format!("write secret failed: {e}")))?;
    fs::set_permissions(TOTP_SECRET_PATH, fs::Permissions::from_mode(0o600))
        .map_err(|e| TotpStateError(format!("chmod secret failed: {e}")))?;
    let empty = serde_json::to_string(&AttemptsDocument::default()).unwrap();
    fs::write(TOTP_ATTEMPTS_PATH, format!("{empty}\n"))
        .map_err(|e| TotpStateError(format!("write attempts failed: {e}")))?;
    fs::set_permissions(TOTP_ATTEMPTS_PATH, fs::Permissions::from_mode(0o600))
        .map_err(|e| TotpStateError(format!("chmod attempts failed: {e}")))?;
    Ok(())
}

pub fn remove_setup_files() -> Result<(), TotpStateError> {
    for p in [TOTP_SECRET_PATH, TOTP_ATTEMPTS_PATH] {
        match fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TotpStateError(format!("remove {p} failed: {e}"))),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector_and_qr() {
        // RFC 6238 test secret for SHA1: "12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let secret = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(totp_at(&secret, 59, 30).unwrap(), "287082");
        assert!(verify_totp_code(&secret, "287082", 59, 1).unwrap());
        assert!(!verify_totp_code(&secret, "000000", 59, 1).unwrap());
        let qr = render_qr_ascii(&provisioning_uri(&secret, "alice", "Spear")).unwrap();
        assert!(!qr.is_empty());
    }

    #[test]
    fn migrates_legacy_attempts_json() {
        let legacy = serde_json::json!({"failures": 2, "lockout_until": 1234.5});
        let doc = normalize_attempts(&legacy).unwrap();
        assert_eq!(doc.version, 2);
        assert_eq!(doc.principals["*"].failures, 2);
    }
}
