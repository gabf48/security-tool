use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use crate::types::{CheckResult, CheckStatus, Severity};

const SCOPES: &str = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.settings.basic";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const API: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
const CLIENT_ID_FILE: &str = "gmail_config.json";
const TOKEN_FILE: &str = "gmail_token.json";

fn data_dir() -> std::path::PathBuf {
    dirs::data_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("security-scanner")
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// ─── Token storage ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GmailTokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub expires_at: i64,
    #[serde(default)]
    pub email: Option<String>,
}

impl GmailTokens {
    fn load() -> Option<Self> {
        std::fs::read_to_string(data_dir().join(TOKEN_FILE))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    fn save(&self) -> Result<(), String> {
        std::fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
        std::fs::write(
            data_dir().join(TOKEN_FILE),
            serde_json::to_string_pretty(self).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())
    }
}

/// Built-in OAuth Client ID (Desktop app). Created once in Google Cloud Console
/// and baked into the binary so end clients never configure anything.
/// A local gmail_config.json file (if present) takes precedence — developer override.
const BUILT_IN_CLIENT_ID: &str = "949657831067-9komg0tmnfjbolf18d2itoa9hl1o2ted.apps.googleusercontent.com";

/// Desktop-app OAuth clients require the client_secret on the token endpoint.
/// Injected at build time from the git-ignored gmail_secret.txt (see build.rs),
/// so the value ships inside the binary but never enters version control.
const BUILT_IN_CLIENT_SECRET: &str = match option_env!("GOOGLE_CLIENT_SECRET") {
    Some(s) => s,
    None => "",
};

fn load_client_secret() -> String {
    if let Ok(raw) = std::fs::read_to_string(data_dir().join(CLIENT_ID_FILE)) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(s) = v["client_secret"].as_str() {
                if !s.trim().is_empty() {
                    return s.trim().to_string();
                }
            }
        }
    }
    BUILT_IN_CLIENT_SECRET.to_string()
}

fn load_client_id() -> Result<String, String> {
    // Developer override from local file
    if let Ok(raw) = std::fs::read_to_string(data_dir().join(CLIENT_ID_FILE)) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            let id = v["client_id"].as_str().unwrap_or("").trim().to_string();
            if !id.is_empty() {
                return Ok(id);
            }
        }
    }
    if BUILT_IN_CLIENT_ID.is_empty() {
        return Err("No Google OAuth Client ID configured. Build the app with BUILT_IN_CLIENT_ID set, or configure one via gmail_config.json.".to_string());
    }
    Ok(BUILT_IN_CLIENT_ID.to_string())
}

pub fn set_client_id(client_id: &str) -> Result<(), String> {
    std::fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    std::fs::write(
        data_dir().join(CLIENT_ID_FILE),
        serde_json::json!({ "client_id": client_id.trim() }).to_string(),
    )
    .map_err(|e| e.to_string())
}

pub fn get_client_id() -> String {
    if let Ok(raw) = std::fs::read_to_string(data_dir().join(CLIENT_ID_FILE)) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(id) = v["client_id"].as_str() {
                if !id.trim().is_empty() {
                    return id.trim().to_string();
                }
            }
        }
    }
    BUILT_IN_CLIENT_ID.to_string()
}

#[derive(Serialize)]
pub struct GmailStatus {
    pub connected: bool,
    pub email: Option<String>,
    pub has_client_id: bool,
}

pub fn status() -> GmailStatus {
    match GmailTokens::load() {
        Some(t) => GmailStatus {
            connected: true,
            email: t.email,
            has_client_id: !get_client_id().is_empty(),
        },
        None => GmailStatus {
            connected: false,
            email: None,
            has_client_id: !get_client_id().is_empty(),
        },
    }
}

pub fn disconnect() {
    let _ = std::fs::remove_file(data_dir().join(TOKEN_FILE));
}

pub fn is_connected() -> bool {
    GmailTokens::load().is_some()
}

// ─── OAuth PKCE flow ─────────────────────────────────────────────────────────

fn random_verifier() -> String {
    // ~86 chars from two UUIDs + timestamp; hex is valid for PKCE verifiers
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}{}{:08x}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple(),
        (nanos & 0xFFFF_FFFF) as u32
    )
}

async fn fetch_profile_email(client: &reqwest::Client, access_token: &str) -> Option<String> {
    let resp = client
        .get(format!("{}/profile", API))
        .bearer_auth(access_token)
        .send()
        .await
        .ok()?;
    let v: serde_json::Value = resp.json().await.ok()?;
    v["emailAddress"].as_str().map(|s| s.to_string())
}

/// Full connect flow: opens the system browser, waits for the loopback redirect,
/// exchanges the code (PKCE) and stores tokens. Returns the connected email.
pub async fn connect() -> Result<String, String> {
    let client_id = load_client_id()?;
    let verifier = random_verifier();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = uuid::Uuid::new_v4().simple().to_string();

    // Loopback listener — try the preferred port, fall back to any free port
    let listener = TcpListener::bind("127.0.0.1:1457")
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .map_err(|e| format!("Cannot start local OAuth listener: {}", e))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let redirect = format!("http://localhost:{}/", port);

    let url = format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt=consent&state={}&code_challenge={}&code_challenge_method=S256",
        AUTH_URL,
        percent_encode(&client_id),
        percent_encode(&redirect),
        percent_encode(SCOPES),
        state,
        challenge
    );

    tauri_plugin_opener::open_url(&url, None::<&str>)
        .map_err(|e| format!("Failed to open browser: {}", e))?;

    // Wait for Google to redirect back with ?code=...
    let code = tokio::time::timeout(
        Duration::from_secs(180),
        tokio::task::spawn_blocking(move || -> Result<String, String> {
        let (mut stream, _) = listener.accept().map_err(|e| format!("OAuth wait failed: {}", e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));

        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).to_string();

        let body = "<html><body style='font-family:sans-serif;background:#0b1220;color:#e2e8f0;padding:40px'>\
<h2>&#9989; Gmail connection completed</h2><p>You can close this window and return to Security Scanner.</p></body></html>";
        let _ = stream.write_all(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ).as_bytes());

        let query = request.lines().next().unwrap_or("").split('?').nth(1).unwrap_or("");
        for pair in query.split('&') {
            let mut kv = pair.splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                if k == "code" {
                    return Ok(v.to_string());
                }
            }
        }
        Err("No authorization code received (was consent denied?)".to_string())
        })
    )
    .await
    .map_err(|_| "Gmail connection timed out (3 minutes)".to_string())?
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;

    // Exchange code for tokens
    let client = reqwest::Client::new();
    let secret = load_client_secret();
    let mut form: Vec<(&str, &str)> = vec![
        ("client_id", client_id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("grant_type", "authorization_code"),
        ("code_verifier", verifier.as_str()),
    ];
    if !secret.is_empty() {
        form.push(("client_secret", secret.as_str()));
    }
    let resp = client
        .post(TOKEN_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    if let Some(err) = v["error"].as_str() {
        return Err(format!("Google OAuth error: {} — {}", err, v["error_description"].as_str().unwrap_or("")));
    }

    let access_token = v["access_token"].as_str().ok_or("No access_token in response")?.to_string();
    let expires_in = v["expires_in"].as_i64().unwrap_or(3600);
    let refresh_token = v["refresh_token"].as_str().map(|s| s.to_string());
    let email = fetch_profile_email(&client, &access_token).await;

    let tokens = GmailTokens {
        access_token,
        refresh_token,
        expires_at: chrono::Utc::now().timestamp() + expires_in - 60,
        email,
    };
    tokens.save()?;

    Ok(tokens.email.clone().unwrap_or_else(|| "connected".to_string()))
}

/// Returns a valid access token, refreshing it when expired.
async fn fresh_token(tokens: &mut GmailTokens) -> Result<String, String> {
    if chrono::Utc::now().timestamp() < tokens.expires_at && !tokens.access_token.is_empty() {
        return Ok(tokens.access_token.clone());
    }
    let refresh = tokens
        .refresh_token
        .as_deref()
        .ok_or("Token expired and no refresh token available — reconnect Gmail")?
        .to_string();
    let client_id = load_client_id()?;
    let secret = load_client_secret();
    let mut form: Vec<(&str, &str)> = vec![
        ("client_id", client_id.as_str()),
        ("refresh_token", refresh.as_str()),
        ("grant_type", "refresh_token"),
    ];
    if !secret.is_empty() {
        form.push(("client_secret", secret.as_str()));
    }

    let resp = reqwest::Client::new()
        .post(TOKEN_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    if let Some(err) = v["error"].as_str() {
        return Err(format!("Token refresh failed: {} — reconnect Gmail", err));
    }
    let access_token = v["access_token"].as_str().ok_or("No access_token in refresh response")?.to_string();
    let expires_in = v["expires_in"].as_i64().unwrap_or(3600);
    tokens.access_token = access_token.clone();
    tokens.expires_at = chrono::Utc::now().timestamp() + expires_in - 60;
    if let Some(rt) = v["refresh_token"].as_str() {
        tokens.refresh_token = Some(rt.to_string());
    }
    tokens.save().ok();
    Ok(access_token)
}

// ─── Audit ───────────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct Finding {
    pub severity: String, // high | medium | info
    pub title: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct GmailAuditReport {
    pub email: String,
    pub messages_total: u64,
    pub verdict: String, // passed | warning | failed
    pub findings: Vec<Finding>,
    pub counts: serde_json::Value,
    pub manual_checklist: Vec<String>,
}

const MANUAL_CHECKLIST: &[&str] = &[
    "Verify 2-Step Verification is ON: myaccount.google.com/signinoptions/twosv",
    "Review recent security activity: myaccount.google.com/notifications (unfamiliar devices/locations)",
    "Review app passwords & third-party access: myaccount.google.com/apppasswords",
    "Check recovery email/phone are yours: myaccount.google.com/signinoptions/recovery",
];

/// Gmail API GET that tolerates 404/403 (endpoint not configured / no access).
async fn api_get(client: &reqwest::Client, url: &str, token: &str) -> Result<Option<serde_json::Value>, String> {
    let resp = client.get(url).bearer_auth(token).send().await.map_err(|e| e.to_string())?;
    if resp.status() == 401 {
        return Err("AUTH_EXPIRED".to_string());
    }
    if resp.status().is_success() {
        return Ok(resp.json().await.ok());
    }
    Ok(None)
}

/// Normalize PowerShell/Gmail-style single object vs array JSON.
fn as_array(v: &serde_json::Value, key: &str) -> Vec<serde_json::Value> {
    match &v[key] {
        serde_json::Value::Array(arr) => arr.clone(),
        serde_json::Value::Object(_) if !v[key].is_null() => vec![v[key].clone()],
        _ => Vec::new(),
    }
}

pub async fn audit() -> Result<GmailAuditReport, String> {
    let mut tokens = GmailTokens::load().ok_or("Gmail not connected")?;
    let token = match fresh_token(&mut tokens).await {
        Ok(t) => t,
        Err(e) if e.contains("AUTH_EXPIRED") || e.contains("refresh") => {
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let client = reqwest::Client::new();

    // Account profile
    let profile = api_get(&client, &format!("{}/profile", API), &token)
        .await?
        .ok_or("Cannot read Gmail profile")?;
    let email = profile["emailAddress"].as_str().unwrap_or("?").to_string();
    let messages_total = profile["messagesTotal"].as_u64().unwrap_or(0);

    let mut findings: Vec<Finding> = Vec::new();
    let mut worst: u8 = 0; // 0 ok, 1 warning, 2 failed

    // 1. Auto-forwarding — the classic account-takeover signal
    if let Ok(Some(fwd)) = api_get(&client, &format!("{}/settings/autoForwarding", API), &token).await {
        if fwd["enabled"].as_bool().unwrap_or(false) {
            let addr = fwd["emailAddress"].as_str().unwrap_or("?");
            let own = addr.eq_ignore_ascii_case(&email);
            findings.push(Finding {
                severity: if own { "medium" } else { "high" }.to_string(),
                title: "Automatic forwarding enabled".to_string(),
                detail: format!(
                    "All incoming mail is forwarded to {}{}",
                    addr,
                    if own { " (your own address — still unusual)" } else { " — EXTERNAL address, prime account-takeover signal" }
                ),
            });
            worst = worst.max(if own { 1 } else { 2 });
        }
    }

    // 2. Filters — hidden delete/forward rules that conceal security mail
    if let Ok(Some(filters)) = api_get(&client, &format!("{}/settings/filters", API), &token).await {
        let list = as_array(&filters, "filter");
        let mut hide_count = 0usize;
        for f in &list {
            let action = &f["action"];
            let criteria = &f["criteria"];
            let hides_security = {
                let q = criteria["query"].as_str().unwrap_or("").to_lowercase();
                let subj = criteria["subject"].as_str().unwrap_or("").to_lowercase();
                q.contains("accounts.google.com") || q.contains("security") || q.contains("alert")
                    || subj.contains("security") || subj.contains("alert") || subj.contains("code")
            };
            if (action["forward"].as_bool().unwrap_or(false) || action["delete"].as_bool().unwrap_or(false) || action["trash"].as_bool().unwrap_or(false))
                && hides_security
            {
                hide_count += 1;
            }
        }
        if hide_count > 0 {
            findings.push(Finding {
                severity: "high".to_string(),
                title: "Filters hide security-related mail".to_string(),
                detail: format!(
                    "{} filter(s) delete/trash/forward messages matching security keywords (Google alerts, codes) — attacker pattern to hide intrusion evidence",
                    hide_count
                ),
            });
            worst = worst.max(2);
        } else if !list.is_empty() {
            findings.push(Finding {
                severity: "info".to_string(),
                title: format!("{} filter(s) configured", list.len()),
                detail: "Review them at Gmail > Settings > Filters and Blocked Addresses".to_string(),
            });
        }
    }

    // 3. Send-as addresses
    if let Ok(Some(sendas)) = api_get(&client, &format!("{}/settings/sendAs", API), &token).await {
        for s in as_array(&sendas, "sendAs") {
            let addr = s["sendAsEmail"].as_str().unwrap_or("?");
            let status = s["verificationStatus"].as_str().unwrap_or("?");
            if !addr.eq_ignore_ascii_case(&email) {
                findings.push(Finding {
                    severity: if status == "accepted" { "medium" } else { "info" }.to_string(),
                    title: "Additional send-as address".to_string(),
                    detail: format!("{} can send as this account (verification: {})", addr, status),
                });
                if status == "accepted" {
                    worst = worst.max(1);
                }
            }
        }
    }

    // 4. Exposure counts (counts only — no content is read or stored)
    let queries = [
        ("security_alerts_90d", "from:(no-reply@accounts.google.com) newer_than:90d"),
        ("verification_codes_90d", "(\"verification code\" OR \"cod de verificare\") newer_than:90d"),
        ("password_reset_mail_90d", "subject:(password OR parolă OR parole) newer_than:90d"),
    ];
    let mut counts = serde_json::Map::new();
    let mut otp_total = 0u64;
    for (name, q) in queries {
        let url = format!(
            "{}/messages?maxResults=100&q={}",
            API,
            percent_encode(q)
        );
        match api_get(&client, &url, &token).await {
            Ok(Some(v)) => {
                let n = as_array(&v, "messages").len() as u64;
                counts.insert(name.to_string(), serde_json::json!(n));
                if name.contains("verification") || name.contains("password") {
                    otp_total += n;
                }
            }
            _ => {
                counts.insert(name.to_string(), serde_json::Value::Null);
            }
        }
    }
    if otp_total >= 20 {
        findings.push(Finding {
            severity: "medium".to_string(),
            title: "Many security-sensitive messages in mailbox".to_string(),
            detail: format!(
                "~{} verification/password messages in the last 90 days — consider purging old OTP mails",
                otp_total
            ),
        });
        worst = worst.max(1);
    }

    let verdict = if worst >= 2 { "failed" } else if worst == 1 { "warning" } else { "passed" };

    Ok(GmailAuditReport {
        email,
        messages_total,
        verdict: verdict.to_string(),
        findings,
        counts: serde_json::Value::Object(counts),
        manual_checklist: MANUAL_CHECKLIST.iter().map(|s| s.to_string()).collect(),
    })
}

/// Scan integration: wraps the audit into a CheckResult for the main scan flow.
pub async fn audit_check() -> CheckResult {
    let base = |status, severity, details: String| CheckResult {
        id: "gmail".to_string(),
        name: "Gmail Account Audit".to_string(),
        description: "Gmail account security: forwarding, filters, send-as, sensitive mail exposure".to_string(),
        severity,
        status,
        details,
        remediation: None,
    };

    match audit().await {
        Ok(report) => {
            let high = report.findings.iter().any(|f| f.severity == "high");
            let medium = report.findings.iter().any(|f| f.severity == "medium");

            // Per-area verdicts so the user can see exactly what was checked
            let has = |needle: &str| report.findings.iter().any(|f| f.title.to_lowercase().contains(needle));
            let fwd = if has("forwarding") { "❌ ENABLED" } else { "✅ disabled" };
            let filt = if has("hide security") { "❌ hides security mail" } else if has("filter") { "⚠️ configured — review" } else { "✅ clean" };
            let sendas = if has("send-as") { "⚠️ extra address" } else { "✅ only own address" };
            let num = |k: &str| report.counts[k].as_u64().map(|v| v.to_string()).unwrap_or_else(|| "—".to_string());
            let verdict_word = match report.verdict.as_str() {
                "failed" => "FAILED — compromise signals",
                "warning" => "WARNING — suspicious settings",
                _ => "CLEAN",
            };

            let details = format!(
                "{} ({} messages) — {}. Checked read-only: auto-forwarding {}, filters {}, send-as {}. 90-day exposure: {} Google security alerts, {} verification-code mails, {} password-reset mails (counts only, no content read).",
                report.email,
                report.messages_total,
                verdict_word,
                fwd,
                filt,
                sendas,
                num("security_alerts_90d"),
                num("verification_codes_90d"),
                num("password_reset_mail_90d"),
            );
            let (status, severity) = if high {
                (CheckStatus::Failed, Severity::High)
            } else if medium || report.verdict == "warning" {
                (CheckStatus::Warning, Severity::Medium)
            } else {
                (CheckStatus::Passed, Severity::Info)
            };
            base(status, severity, details)
        }
        Err(e) => base(CheckStatus::Error, Severity::Info, format!("Gmail audit skipped: {}", e)),
    }
}