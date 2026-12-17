use crate::types::{CheckResult, CheckStatus, Severity};
use std::path::Path;

/// Count rows in a Chromium-family "Login Data" SQLite database.
/// PRIVACY: only COUNT(*) is read — the password column is never queried,
/// decrypted or logged. The file is copied to temp first because Chrome/Edge
/// keep it locked while running.
fn count_login_data(login_data: &Path) -> Option<u64> {
    let tmp = std::env::temp_dir().join(format!("secscan_browsers_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    if std::fs::copy(login_data, &tmp).is_err() {
        return None;
    }
    let result = rusqlite::Connection::open(&tmp)
        .ok()
        .and_then(|conn| {
            conn.query_row("SELECT COUNT(*) FROM logins", [], |row| row.get::<_, i64>(0))
                .ok()
                .map(|n| n.max(0) as u64)
        });
    let _ = std::fs::remove_file(&tmp);
    result
}

/// "Offer to save passwords" flag from Chromium Preferences JSON.
/// None when the flag cannot be determined.
fn save_prompt_flag(user_data: &Path) -> Option<bool> {
    let mut candidates = vec![user_data.join("Preferences")];
    if let Ok(entries) = std::fs::read_dir(user_data) {
        for e in entries.flatten().take(12) {
            candidates.push(e.path().join("Preferences"));
        }
    }
    for path in candidates {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let v: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(b) = v.get("credentials_enable_service").and_then(|x| x.as_bool()) {
            return Some(b);
        }
        if let Some(b) = v
            .get("profile")
            .and_then(|p| p.get("password_manager_enabled"))
            .and_then(|x| x.as_bool())
        {
            return Some(b);
        }
    }
    None
}

/// Chrome/Edge: sum saved-password counts across all profiles.
fn chromium_saved(user_data: &Path) -> (u64, bool) {
    let mut saved = 0u64;
    let mut found = false;
    if let Ok(entries) = std::fs::read_dir(user_data) {
        for e in entries.flatten().take(12) {
            let ld = e.path().join("Login Data");
            if ld.exists() {
                found = true;
                if let Some(c) = count_login_data(&ld) {
                    saved += c;
                }
            }
        }
    }
    (if found { saved } else { 0 }, found)
}

/// Firefox: "count" field of logins.json (metadata only).
fn firefox_saved(profiles_dir: &Path) -> (u64, bool) {
    let mut saved = 0u64;
    let mut found = false;
    if let Ok(entries) = std::fs::read_dir(profiles_dir) {
        for e in entries.flatten().take(12) {
            let path = e.path().join("logins.json");
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    found = true;
                    if let Some(n) = v.get("count").and_then(|x| x.as_u64()) {
                        saved += n;
                    }
                }
            }
        }
    }
    (saved, found)
}

pub async fn check() -> CheckResult {
    let result = |status: CheckStatus, severity: Severity, details: String, remediation: Option<&str>| CheckResult {
        id: "browsers".to_string(),
        name: "Saved Browser Passwords".to_string(),
        description: "Passwords stored in Chrome/Edge/Firefox (count only — contents never read)".to_string(),
        severity,
        status,
        details,
        remediation: remediation.map(|s| s.to_string()),
    };

    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();

    let mut found_any = false;
    let mut total_saved = 0u64;
    let mut prompt_on_any = false;
    let mut parts: Vec<String> = Vec::new();

    for (label, base) in [
        ("Chrome", format!(r"{}\Google\Chrome\User Data", local)),
        ("Edge", format!(r"{}\Microsoft\Edge\User Data", local)),
    ] {
        let user_data = Path::new(&base);
        if !user_data.exists() {
            continue;
        }
        found_any = true;
        let (saved, has_db) = chromium_saved(user_data);
        let prompt = save_prompt_flag(user_data);
        if prompt == Some(true) {
            prompt_on_any = true;
        }
        if has_db {
            total_saved += saved;
        }
        parts.push(format!(
            "{}: {} saved · save prompt: {}",
            label,
            if has_db { saved.to_string() } else { "?".to_string() },
            match prompt {
                Some(true) => "ON".to_string(),
                Some(false) => "OFF".to_string(),
                None => "unknown".to_string(),
            }
        ));
    }

    let ff_profiles = Path::new(&appdata).join("Mozilla").join("Firefox").join("Profiles");
    if ff_profiles.exists() {
        let (saved, has_db) = firefox_saved(&ff_profiles);
        found_any = true;
        if has_db {
            total_saved += saved;
        }
        parts.push(format!("Firefox: {} saved", if has_db { saved.to_string() } else { "?".to_string() }));
    }

    if !found_any {
        return result(
            CheckStatus::Passed,
            Severity::Info,
            "No supported browsers found (Chrome, Edge or Firefox)".to_string(),
            None,
        );
    }

    let details = parts.join(" · ");
    if total_saved == 0 {
        result(
            CheckStatus::Passed,
            Severity::Info,
            format!("No passwords saved in installed browsers — {}", details),
            None,
        )
    } else {
        result(
            CheckStatus::Warning,
            Severity::Medium,
            format!(
                "{} passwords saved in browsers{} — {}",
                total_saved,
                if prompt_on_any { " (save prompt enabled)" } else { "" },
                details
            ),
            Some("Browser-saved passwords are convenient but tied to your Windows account. Use a dedicated password manager instead, clear saved passwords in the browser (chrome://password-manager/passwords, edge://settings/passwords) and disable 'Offer to save passwords'"),
        )
    }
}