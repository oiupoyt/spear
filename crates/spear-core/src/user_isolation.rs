//! Protected-install OS-user isolation validation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAssignment {
    pub telegram_id: i64,
    pub name: String,
    pub os_user: Option<String>,
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct UserIsolationError(pub String);

/// Resolve a Unix username to its UID via `getpwnam`.
pub fn lookup_account_uid(username: &str) -> Option<u32> {
    let c_name = CString::new(username).ok()?;
    // SAFETY: `getpwnam` returns a static pointer; we only read `pw_uid` immediately
    // on the same call before any other passwd lookup. For thread safety we use `getpwnam_r`.
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let pwd = unsafe { pwd.assume_init() };
        return Some(pwd.pw_uid);
    }
}

/// Validate the OS-user boundary for a protected installation.
pub fn validate_protected_user_isolation<F>(
    assignments: &[UserAssignment],
    service_user: &str,
    account_uid: Option<F>,
    service_uid: Option<u32>,
) -> Result<Vec<String>, UserIsolationError>
where
    F: Fn(&str) -> Option<u32>,
{
    let service_user = service_user.trim();
    let mut errors: Vec<String> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    let mut principals_by_target: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut principals_by_uid: BTreeMap<u32, Vec<(String, String)>> = BTreeMap::new();

    if assignments.is_empty() {
        errors.push("users.yaml contains no valid interactive users".to_string());
    }

    for item in assignments {
        let principal = format!("{:?} (telegram_id={})", item.name, item.telegram_id);
        let os_user = item
            .os_user
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if os_user.is_empty() {
            errors.push(format!("user {principal} is missing required os_user"));
            continue;
        }
        if os_user == service_user {
            errors.push(format!(
                "user {principal} maps to service account {service_user:?}"
            ));
            continue;
        }
        targets.push(os_user.clone());
        principals_by_target
            .entry(os_user.clone())
            .or_default()
            .push(principal.clone());
        if let Some(ref lookup) = account_uid {
            let Some(uid) = lookup(&os_user) else {
                errors.push(format!(
                    "user {principal} maps to nonexistent OS account {os_user:?}"
                ));
                continue;
            };
            if let Some(svc_uid) = service_uid
                && uid == svc_uid
            {
                errors.push(format!(
                        "user {principal} maps to OS account {os_user:?}, which resolves to service uid {svc_uid}"
                    ));
                continue;
            }
            principals_by_uid
                .entry(uid)
                .or_default()
                .push((os_user, principal));
        }
    }

    for (os_user, principals) in &principals_by_target {
        if principals.len() > 1 {
            errors.push(format!(
                "OS account {os_user:?} is shared by multiple Telegram principals: {}",
                principals.join(", ")
            ));
        }
    }

    for (uid, resolved) in &principals_by_uid {
        let names: BTreeSet<&str> = resolved.iter().map(|(u, _)| u.as_str()).collect();
        if names.len() > 1 {
            let formatted: Vec<String> = resolved
                .iter()
                .map(|(u, p)| format!("{p} via {u:?}"))
                .collect();
            errors.push(format!(
                "OS uid {uid} is shared by multiple account names and Telegram principals: {}",
                formatted.join(", ")
            ));
        }
    }

    if !errors.is_empty() {
        let detail = errors.join("\n  - ");
        return Err(UserIsolationError(format!(
            "Protected installation requires one unique, non-service os_user for every interactive user:\n  - {detail}\n\
            Assign each users.yaml entry its own existing OS account, distinct from service account {service_user:?}."
        )));
    }

    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_shared_uid_and_service_account() {
        let rows = vec![
            UserAssignment {
                telegram_id: 1,
                name: "alice".into(),
                os_user: Some("alice".into()),
            },
            UserAssignment {
                telegram_id: 2,
                name: "bob".into(),
                os_user: Some("alice_alias".into()),
            },
        ];
        let err = validate_protected_user_isolation(
            &rows,
            "spear",
            Some(|name: &str| match name {
                "alice" | "alice_alias" => Some(1001),
                _ => None,
            }),
            Some(999),
        )
        .unwrap_err();
        assert!(err.to_string().contains("OS uid 1001 is shared"));
    }

    #[test]
    fn accepts_distinct_users() {
        let rows = vec![UserAssignment {
            telegram_id: 1,
            name: "alice".into(),
            os_user: Some("alice".into()),
        }];
        let targets = validate_protected_user_isolation(
            &rows,
            "spear",
            Some(|name: &str| if name == "alice" { Some(1001) } else { None }),
            Some(999),
        )
        .unwrap();
        assert_eq!(targets, vec!["alice"]);
    }
}
