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

// XposedOrNot breach databases (free tier, no key; limits: 2 req/s, 25/h, 100/day per IP).
// Only the connected account's email address is sent to this service.
const XON_CHECK: &str = "https://api.xposedornot.com/v1/check-email/";
const XON_ANALYTICS: &str = "https://api.xposedornot.com/v1/breach-analytics";

fn data_dir() -> std::path::PathBuf {
    dirs::data_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("security-scanner")
}

// ─── Current app user ────────────────────────────────────────────────────────
// The Gmail connection belongs to the signed-in app user, not to the PC.
// The frontend calls set_current_user() on login; tokens are stored per user.
static CURRENT_USER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_current_user(user_id: &str) {
    let clean: String = user_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let mut guard = CURRENT_USER.lock().unwrap();
    *guard = if clean.is_empty() { None } else { Some(clean) };
}

fn current_user() -> Option<String> {
    CURRENT_USER.lock().unwrap().clone()
}

/// Per-user token file; None when no app user is signed in.
fn token_file() -> Option<std::path::PathBuf> {
    current_user().map(|u| data_dir().join(format!("gmail_token_{}.json", u)))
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
        std::fs::read_to_string(token_file()?)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    fn save(&self) -> Result<(), String> {
        let path = token_file().ok_or("No app user signed in — log in before connecting Gmail")?;
        std::fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
        std::fs::write(
            path,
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
    if let Some(path) = token_file() {
        let _ = std::fs::remove_file(path);
    }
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
    if current_user().is_none() {
        return Err("Log in to the app first — the Gmail connection belongs to your account".to_string());
    }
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
    "Review third-party apps/websites with account access: myaccount.google.com/permissions — the Gmail API cannot list these; revoke anything you don't recognize",
    "Review app passwords: myaccount.google.com/apppasswords",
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

/// DNS lookup via DNS-over-HTTPS (dns.google). Returns raw record data strings.
/// Never panics: lookup failures come back as an empty list.
async fn dns_lookup(client: &reqwest::Client, name: &str, rtype: &str) -> Vec<String> {
    let url = format!("https://dns.google/resolve?name={}&type={}", percent_encode(name), rtype);
    let v: Option<serde_json::Value> = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r.json().await.ok(),
        _ => None,
    };
    match v {
        Some(v) => v["Answer"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x["data"].as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

/// Normalize PowerShell/Gmail-style single object vs array JSON.
fn as_array(v: &serde_json::Value, key: &str) -> Vec<serde_json::Value> {
    match &v[key] {
        serde_json::Value::Array(arr) => arr.clone(),
        serde_json::Value::Object(_) if !v[key].is_null() => vec![v[key].clone()],
        _ => Vec::new(),
    }
}

// ─── Breach database check (XposedOrNot) ─────────────────────────────────────

#[derive(Serialize)]
pub struct BreachResult {
    pub checked: bool,
    pub count: u64,
    /// Enriched per-breach details (name, year, records, exposed data) when the
    /// analytics endpoint responded; otherwise best-effort names only.
    pub breaches: Vec<Finding>,
    pub error: Option<String>,
}

/// Checks the connected account's email against the XposedOrNot breach databases.
/// Never fails the audit: network/service errors come back as `error`.
pub async fn breach_check(email: &str) -> BreachResult {
    let empty = BreachResult { checked: false, count: 0, breaches: Vec::new(), error: None };
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(20)).build() {
        Ok(c) => c,
        Err(_) => return empty,
    };

    // 1. Fast check: which breaches contain this email?
    let resp = match client
        .get(format!("{}{}", XON_CHECK, percent_encode(email)))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return BreachResult { error: Some(format!("breach service unreachable: {}", e)), ..empty },
    };
    if resp.status() == 429 {
        return BreachResult { error: Some("breach check rate limit reached (25/h free tier) — try again later".to_string()), ..empty };
    }
    if !resp.status().is_success() {
        return BreachResult { error: Some(format!("breach service returned HTTP {}", resp.status())), ..empty };
    }
    let v: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return BreachResult { error: Some("breach service returned invalid response".to_string()), ..empty },
    };

    // {"Error":"Not found"} → clean. {"breaches":[["A","B",...]],"status":"success"} → hit.
    if v["status"].as_str() != Some("success") {
        return BreachResult { checked: true, count: 0, breaches: Vec::new(), error: None };
    }
    let names: Vec<String> = v["breaches"]
        .as_array()
        .map(|outer| {
            outer
                .iter()
                .flat_map(|item| match item {
                    serde_json::Value::Array(inner) => inner.clone(),
                    other => vec![other.clone()],
                })
                .filter_map(|n| n.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        return BreachResult { checked: true, count: 0, breaches: Vec::new(), error: None };
    }

    // 2. Enrich with year/records/data types (best-effort; ignore failures)
    let mut breaches: Vec<Finding> = Vec::new();
    let analytics: Option<serde_json::Value> = async {
        let r = client
            .get(format!("{}?email={}", XON_ANALYTICS, percent_encode(email)))
            .send()
            .await
            .ok()?;
        if !r.status().is_success() {
            return None;
        }
        r.json::<serde_json::Value>().await.ok()
    }
    .await;
    if let Some(av) = analytics {
        if let Some(list) = av["ExposedBreaches"]["breaches_details"].as_array() {
            for b in list {
                let name = b["breach"].as_str().unwrap_or("?");
                let year = b["xposed_date"].as_str().unwrap_or("");
                let records = b["xposed_records"].as_u64().unwrap_or(0);
                let data = b["xposed_data"].as_str().unwrap_or("");
                let mut detail = String::new();
                if !year.is_empty() { detail.push_str(&format!("year {}", year)); }
                if records > 0 { detail.push_str(&format!(" · {} records", records)); }
                if !data.is_empty() { detail.push_str(&format!(" · exposed: {}", data)); }
                breaches.push(Finding {
                    severity: "high".to_string(),
                    title: format!("Breached site: {}", name),
                    detail: if detail.is_empty() { "exposed in a known data breach".to_string() } else { detail },
                });
            }
        }
    }
    // Fallback: plain names if analytics didn't respond
    if breaches.is_empty() {
        breaches = names.iter().map(|n| Finding {
            severity: "high".to_string(),
            title: format!("Breached site: {}", n),
            detail: "exposed in a known data breach".to_string(),
        }).collect();
    }

    BreachResult { checked: true, count: breaches.len() as u64, breaches, error: None }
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

    // 3b. Delegates — other Google accounts granted mailbox access
    if let Ok(Some(dels)) = api_get(&client, &format!("{}/settings/delegates", API), &token).await {
        for d in as_array(&dels, "delegate") {
            let addr = d["delegateEmail"].as_str().unwrap_or("?");
            let can_receive = d["canReceive"].as_bool().unwrap_or(false);
            let can_send = d["canSend"].as_bool().unwrap_or(false);
            findings.push(Finding {
                severity: if can_receive { "high" } else { "medium" }.to_string(),
                title: "Mailbox delegate".to_string(),
                detail: format!(
                    "{} has access to this mailbox (can read: {}, can send: {}) — revoke if you don't recognize it",
                    addr,
                    if can_receive { "yes" } else { "no" },
                    if can_send { "yes" } else { "no" }
                ),
            });
            worst = worst.max(if can_receive { 2 } else { 1 });
        }
    }

    // 3c. Legacy protocol access (IMAP/POP) — weaker auth path
    for (label, path) in [("IMAP", "imap"), ("POP", "pop")] {
        if let Ok(Some(s)) = api_get(&client, &format!("{}/settings/{}", API, path), &token).await {
            if !as_array(&s, "accessWindow").is_empty() {
                findings.push(Finding {
                    severity: "medium".to_string(),
                    title: format!("Legacy {} access enabled", label),
                    detail: format!(
                        "{} is open on this account — {} allows app-passwords and bypasses some modern protections; disable if you don't use a desktop mail client",
                        label, label
                    ),
                });
                worst = worst.max(1);
            }
        }
    }

    // 3d. Recovery email/phone
    if let Ok(Some(rec)) = api_get(&client, &format!("{}/settings/recovery", API), &token).await {
        let has_email = rec["recoveryEmail"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
        let has_phone = rec["recoveryPhone"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
        if !has_email && !has_phone {
            findings.push(Finding {
                severity: "medium".to_string(),
                title: "No recovery email/phone".to_string(),
                detail: "Account cannot be recovered if access is lost — add recovery options at myaccount.google.com/signinoptions/recovery".to_string(),
            });
            worst = worst.max(1);
        }
    }

    // 3e. Vacation responder (auto-reply) — classic takeover pattern
    if let Ok(Some(v)) = api_get(&client, &format!("{}/settings/vacation", API), &token).await {
        if v["enableAutoReply"].as_bool().unwrap_or(false) {
            let subject = v["responseBodySubject"].as_str().unwrap_or("");
            findings.push(Finding {
                severity: "high".to_string(),
                title: "Vacation responder (auto-reply) enabled".to_string(),
                detail: format!(
                    "Auto-reply is ON{} — an enabled vacation responder is a known account-takeover pattern (replies get redirected to the attacker); verify and disable at Gmail > Settings > Vacation responder",
                    if subject.is_empty() { String::new() } else { format!(" (subject: \"{}\")", subject) }
                ),
            });
            worst = worst.max(2);
        }
    }

    // 3f. Drafts count (metadata only — draft contents are never read)
    if let Ok(Some(d)) = api_get(&client, &format!("{}/drafts?maxResults=500", API), &token).await {
        let n = as_array(&d, "drafts").len();
        if n >= 10 {
            findings.push(Finding {
                severity: "medium".to_string(),
                title: format!("{} drafts present", n),
                detail: "Unexpectedly many drafts can indicate attacker-prepared mail. Draft contents are NOT inspected (privacy) — review them manually in Gmail".to_string(),
            });
            worst = worst.max(1);
        } else if n > 0 {
            findings.push(Finding {
                severity: "info".to_string(),
                title: format!("{} draft(s) present", n),
                detail: "Draft contents are not inspected (privacy). Unexpected drafts may indicate attacker-prepared mail".to_string(),
            });
        }
    }

    // 3g. Domain email authentication (SPF/DKIM/DMARC/MX) via DNS-over-HTTPS
    let domain = email.rsplit('@').next().unwrap_or("").trim().to_lowercase();
    let personal_domain = domain.is_empty() || domain == "gmail.com" || domain == "googlemail.com";
    if !personal_domain {
        let mx = dns_lookup(&client, &domain, "MX").await;
        let spf = dns_lookup(&client, &domain, "TXT")
            .await
            .iter()
            .any(|r| r.to_lowercase().contains("v=spf1"));
        let dmarc = dns_lookup(&client, &format!("_dmarc.{}", domain), "TXT")
            .await
            .iter()
            .any(|r| r.to_lowercase().contains("v=dmarc1"));
        let mut dkim = false;
        for selector in ["google", "selector1", "selector2", "default", "selector", "k1", "dkim"] {
            if dns_lookup(&client, &format!("{}._domainkey.{}", selector, domain), "TXT")
                .await
                .iter()
                .any(|r| r.contains("v=DKIM1"))
            {
                dkim = true;
                break;
            }
        }
        if mx.is_empty() {
            findings.push(Finding {
                severity: "info".to_string(),
                title: "No MX records for domain".to_string(),
                detail: format!("{} has no mail exchanger records — the domain may not receive mail at all", domain),
            });
        }
        if !spf {
            findings.push(Finding {
                severity: "medium".to_string(),
                title: "SPF record missing".to_string(),
                detail: format!("No SPF record for {} — anyone can send mail claiming to be from this domain", domain),
            });
            worst = worst.max(1);
        }
        if !dmarc {
            findings.push(Finding {
                severity: "medium".to_string(),
                title: "DMARC record missing".to_string(),
                detail: format!("No DMARC policy for {} — receiving servers get no instructions about spoofed mail from this domain", domain),
            });
            worst = worst.max(1);
        }
        if !dkim {
            findings.push(Finding {
                severity: "info".to_string(),
                title: "DKIM signature not detected".to_string(),
                detail: format!("No DKIM record found under common selectors for {} — signed mail cannot be verified (a non-standard selector may be in use)", domain),
            });
        }
        if spf && dmarc && dkim {
            findings.push(Finding {
                severity: "info".to_string(),
                title: "Domain email authentication OK".to_string(),
                detail: format!("SPF, DKIM and DMARC records are all present for {}", domain),
            });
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

    // 5. Breach database check — is this email sold/leaked on known breach sites?
    let breach = breach_check(&email).await;
    counts.insert("breach_count".to_string(), match breach.checked {
        true => serde_json::json!(breach.count),
        false => serde_json::Value::Null,
    });
    match (breach.checked, breach.error) {
        (true, _) if breach.count > 0 => {
            let mut detail = format!(
                "This email appears in {} known data breach(es) — reused passwords may already be cracked and sold. Top breaches:",
                breach.count
            );
            for f in breach.breaches.iter().take(8) {
                detail.push_str(&format!("\n• {} — {}", f.title, f.detail));
            }
            if breach.count > 8 {
                detail.push_str(&format!("\n… and {} more", breach.count - 8));
            }
            detail.push_str("\nAction: change the password on every listed service and enable 2-Step Verification everywhere.");
            findings.push(Finding {
                severity: "high".to_string(),
                title: format!("Email found in {} data breaches", breach.count),
                detail,
            });
            worst = worst.max(2);
        }
        (true, _) => {
            findings.push(Finding {
                severity: "info".to_string(),
                title: "Email not found in known breaches".to_string(),
                detail: "Checked against XposedOrNot breach databases — no known exposure. Still reuse-protect with a password manager.".to_string(),
            });
        }
        (false, Some(e)) => {
            findings.push(Finding {
                severity: "info".to_string(),
                title: "Breach check unavailable".to_string(),
                detail: e,
            });
        }
        (false, None) => {}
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

/// Scan integration: one CheckResult per audit area so the Full Report shows
/// each Gmail issue separately (and the score counts each area only once).
pub async fn audit_checks() -> Vec<CheckResult> {
    let report = match audit().await {
        Ok(r) => r,
        Err(e) => {
            return vec![CheckResult {
                id: "gmail".to_string(),
                name: "Gmail Account Audit".to_string(),
                description: "Gmail account security audit".to_string(),
                severity: Severity::Info,
                status: CheckStatus::Error,
                details: format!("Gmail audit skipped: {}", e),
                remediation: None,
            }]
        }
    };

    let find = |needle: &str| {
        report
            .findings
            .iter()
            .find(|f| f.title.to_lowercase().contains(needle))
    };
    let mk = |id: &str, name: &str, description: &str, status: CheckStatus, severity: Severity, details: String, remediation: Option<&str>| CheckResult {
        id: id.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        severity,
        status,
        details,
        remediation: remediation.map(|s| s.to_string()),
    };

    let mut out = Vec::new();

    // 1. Auto-forwarding
    match find("automatic forwarding") {
        Some(f) => out.push(mk(
            "gmail_forwarding",
            "Gmail: Auto-Forwarding",
            "All incoming mail forwarded to another address (classic takeover signal)",
            if f.severity == "high" { CheckStatus::Failed } else { CheckStatus::Warning },
            if f.severity == "high" { Severity::High } else { Severity::Medium },
            format!("{} — {}", report.email, f.detail),
            Some("Remove unknown forwarding rules: Gmail > Settings > Auto-forwarding"),
        )),
        None => out.push(mk(
            "gmail_forwarding",
            "Gmail: Auto-Forwarding",
            "All incoming mail forwarded to another address (classic takeover signal)",
            CheckStatus::Passed,
            Severity::Info,
            "No automatic forwarding configured (checked read-only)".to_string(),
            None,
        )),
    }

    // 2. Filters hiding security mail
    if let Some(f) = find("hide security") {
        out.push(mk(
            "gmail_filters",
            "Gmail: Mail Filters",
            "Filters that delete/forward security-related mail (attacker pattern)",
            CheckStatus::Failed,
            Severity::High,
            format!("{} — {}", report.email, f.detail),
            Some("Review at Gmail > Settings > Filters and Blocked Addresses; delete unknown rules"),
        ));
    } else if let Some(f) = find("filter") {
        out.push(mk(
            "gmail_filters",
            "Gmail: Mail Filters",
            "Filters that delete/forward security-related mail (attacker pattern)",
            CheckStatus::Warning,
            Severity::Info,
            format!("{} — {}", report.email, f.detail),
            None,
        ));
    } else {
        out.push(mk(
            "gmail_filters",
            "Gmail: Mail Filters",
            "Filters that delete/forward security-related mail (attacker pattern)",
            CheckStatus::Passed,
            Severity::Info,
            "No filters that hide security-related mail".to_string(),
            None,
        ));
    }

    // 3. Send-as addresses
    match find("send-as") {
        Some(f) => out.push(mk(
            "gmail_sendas",
            "Gmail: Send-As Addresses",
            "Addresses that can send email as this account",
            if f.severity == "medium" { CheckStatus::Warning } else { CheckStatus::Passed },
            if f.severity == "medium" { Severity::Medium } else { Severity::Info },
            format!("{} — {}", report.email, f.detail),
            Some("Remove unknown send-as addresses: Gmail > Settings > Accounts"),
        )),
        None => out.push(mk(
            "gmail_sendas",
            "Gmail: Send-As Addresses",
            "Addresses that can send email as this account",
            CheckStatus::Passed,
            Severity::Info,
            "Only the account's own address can send as it".to_string(),
            None,
        )),
    }

    // 3b+3d. Delegates & recovery — who else can access the account
    let access_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.title.to_lowercase().contains("delegate") || f.title.to_lowercase().contains("recovery"))
        .collect();
    if access_findings.is_empty() {
        out.push(mk(
            "gmail_access",
            "Gmail: Delegates & Recovery",
            "Other accounts with mailbox access; recovery options configured",
            CheckStatus::Passed,
            Severity::Info,
            "No mailbox delegates; recovery email/phone configured".to_string(),
            None,
        ));
    } else {
        let worst_sev = access_findings.iter().any(|f| f.severity == "high");
        let details = access_findings
            .iter()
            .map(|f| format!("{} — {}", f.title, f.detail))
            .collect::<Vec<_>>()
            .join("\n");
        out.push(mk(
            "gmail_access",
            "Gmail: Delegates & Recovery",
            "Other accounts with mailbox access; recovery options configured",
            if worst_sev { CheckStatus::Failed } else { CheckStatus::Warning },
            if worst_sev { Severity::High } else { Severity::Medium },
            format!("{} — {}", report.email, details),
            Some("Revoke unknown delegates: Google Account > Security > Third-party access; add recovery options at myaccount.google.com/signinoptions/recovery"),
        ));
    }

    // 3c. Legacy protocol access (IMAP/POP)
    let legacy: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.title.to_lowercase().contains("legacy"))
        .collect();
    if legacy.is_empty() {
        out.push(mk(
            "gmail_legacy",
            "Gmail: Legacy Protocol Access",
            "IMAP/POP access (app-passwords, weaker auth path)",
            CheckStatus::Passed,
            Severity::Info,
            "IMAP and POP disabled on this account".to_string(),
            None,
        ));
    } else {
        let details = legacy
            .iter()
            .map(|f| format!("{} — {}", f.title, f.detail))
            .collect::<Vec<_>>()
            .join("\n");
        out.push(mk(
            "gmail_legacy",
            "Gmail: Legacy Protocol Access",
            "IMAP/POP access (app-passwords, weaker auth path)",
            CheckStatus::Warning,
            Severity::Medium,
            format!("{} — {}", report.email, details),
            Some("Disable if unused: myaccount.google.com/security → less secure apps / Gmail settings > Forwarding and POP/IMAP"),
        ));
    }

    // 4. Breach database exposure
    if let Some(f) = find("data breaches") {
        out.push(mk(
            "gmail_breach",
            "Gmail: Breach Database Exposure",
            "Is this email exposed in known data breaches (passwords sold/leaked)?",
            CheckStatus::Failed,
            Severity::High,
            f.detail.clone(),
            Some("Change the password on every listed service and enable 2-Step Verification everywhere"),
        ));
    } else if find("not found in known breaches").is_some() {
        out.push(mk(
            "gmail_breach",
            "Gmail: Breach Database Exposure",
            "Is this email exposed in known data breaches (passwords sold/leaked)?",
            CheckStatus::Passed,
            Severity::Info,
            format!("{} — not found in XposedOrNot breach databases", report.email),
            None,
        ));
    } else {
        let note = find("unavailable").map(|f| f.detail.clone()).unwrap_or_else(|| "service unavailable".to_string());
        out.push(mk(
            "gmail_breach",
            "Gmail: Breach Database Exposure",
            "Is this email exposed in known data breaches (passwords sold/leaked)?",
            CheckStatus::Skipped,
            Severity::Info,
            format!("Breach check skipped: {}", note),
            None,
        ));
    }

    // 5. Sensitive-mail exposure counts
    let num = |k: &str| report.counts[k].as_u64().map(|v| v.to_string()).unwrap_or_else(|| "—".to_string());
    if let Some(f) = find("security-sensitive") {
        out.push(mk(
            "gmail_exposure",
            "Gmail: Sensitive Mail Exposure",
            "Volume of OTP / password-reset / security-alert mails in the mailbox (counts only)",
            CheckStatus::Warning,
            Severity::Medium,
            format!("{} — {}", report.email, f.detail),
            Some("Purge old verification-code and password-reset mails"),
        ));
    } else {
        out.push(mk(
            "gmail_exposure",
            "Gmail: Sensitive Mail Exposure",
            "Volume of OTP / password-reset / security-alert mails in the mailbox (counts only)",
            CheckStatus::Passed,
            Severity::Info,
            format!(
                "{} ({} messages) — 90-day exposure: {} Google security alerts, {} verification-code mails, {} password-reset mails (counts only, no content read)",
                report.email,
                report.messages_total,
                num("security_alerts_90d"),
                num("verification_codes_90d"),
                num("password_reset_mail_90d"),
            ),
            None,
        ));
    }

    // 5b. Vacation responder (auto-reply hijack pattern)
    if let Some(f) = find("vacation responder") {
        out.push(mk(
            "gmail_vacation",
            "Gmail: Vacation Responder",
            "Auto-reply enabled — classic account-takeover pattern",
            CheckStatus::Failed,
            Severity::High,
            format!("{} — {}", report.email, f.detail),
            Some("Disable at Gmail > Settings > Vacation responder (or myaccount.google.com), then change your password"),
        ));
    } else {
        out.push(mk(
            "gmail_vacation",
            "Gmail: Vacation Responder",
            "Auto-reply enabled — classic account-takeover pattern",
            CheckStatus::Passed,
            Severity::Info,
            format!("{} — vacation responder (auto-reply) is disabled", report.email),
            None,
        ));
    }

    // 5c. Drafts (count only — contents never read)
    let drafts_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.title.to_lowercase().contains("draft"))
        .collect();
    if drafts_findings.iter().any(|f| f.severity == "medium") {
        let detail = drafts_findings.iter().map(|f| f.detail.clone()).collect::<Vec<_>>().join("\n");
        out.push(mk(
            "gmail_drafts",
            "Gmail: Drafts Review",
            "Attacker-prepared mail left as drafts",
            CheckStatus::Warning,
            Severity::Medium,
            format!("{} — {}", report.email, detail),
            Some("Review and delete unexpected drafts in Gmail > Drafts"),
        ));
    } else if let Some(f) = drafts_findings.first() {
        out.push(mk(
            "gmail_drafts",
            "Gmail: Drafts Review",
            "Attacker-prepared mail left as drafts",
            CheckStatus::Passed,
            Severity::Info,
            format!("{} — {}", report.email, f.detail),
            None,
        ));
    } else {
        out.push(mk(
            "gmail_drafts",
            "Gmail: Drafts Review",
            "Attacker-prepared mail left as drafts",
            CheckStatus::Passed,
            Severity::Info,
            format!("{} — no drafts in the mailbox", report.email),
            None,
        ));
    }

    // 5d. Domain email authentication (SPF/DKIM/DMARC) — only for company domains
    let email_domain = report.email.rsplit('@').next().unwrap_or("").to_lowercase();
    let personal_domain = email_domain.is_empty() || email_domain == "gmail.com" || email_domain == "googlemail.com";
    if personal_domain {
        out.push(mk(
            "gmail_dns",
            "Gmail: Email Authentication (DNS)",
            "SPF/DKIM/DMARC records protect the domain from spoofing",
            CheckStatus::Passed,
            Severity::Info,
            format!("{} — personal Gmail account; DNS authentication is managed by Google", report.email),
            None,
        ));
    } else {
        let dns_findings: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                let t = f.title.to_lowercase();
                t.contains("spf") || t.contains("dmarc") || t.contains("dkim") || t.contains("mx record")
            })
            .collect();
        if dns_findings.is_empty() {
            out.push(mk(
                "gmail_dns",
                "Gmail: Email Authentication (DNS)",
                "SPF/DKIM/DMARC records protect the domain from spoofing",
                CheckStatus::Skipped,
                Severity::Info,
                format!("{} — DNS lookup unavailable (offline?)", report.email),
                None,
            ));
        } else if dns_findings.iter().any(|f| f.severity == "medium") {
            let detail = dns_findings.iter().map(|f| format!("{} — {}", f.title, f.detail)).collect::<Vec<_>>().join("\n");
            out.push(mk(
                "gmail_dns",
                "Gmail: Email Authentication (DNS)",
                "SPF/DKIM/DMARC records protect the domain from spoofing",
                CheckStatus::Warning,
                Severity::High,
                format!("{} — {}", report.email, detail),
                Some("Ask your email/IT provider to publish SPF, DKIM and DMARC records for this domain — without them anyone can send mail as @yourdomain"),
            ));
        } else {
            let detail = dns_findings.iter().map(|f| format!("{} — {}", f.title, f.detail)).collect::<Vec<_>>().join("\n");
            out.push(mk(
                "gmail_dns",
                "Gmail: Email Authentication (DNS)",
                "SPF/DKIM/DMARC records protect the domain from spoofing",
                CheckStatus::Passed,
                Severity::Info,
                format!("{} — {}", report.email, detail),
                None,
            ));
        }
    }

    // 6. Third-party app access — Google exposes no public API for this list,
    // so this is a guided manual check (surfaced in the scan, not auto-verified)
    out.push(mk(
        "gmail_third_party",
        "Gmail: Third-Party App Access",
        "Websites and apps connected to this Google account (OAuth grants)",
        CheckStatus::Skipped,
        Severity::Info,
        format!(
            "{} — Google does not allow automated verification of this list. \
             Check it manually at myaccount.google.com/permissions (Security > Third-party apps with access). \
             Revoke any app you do not recognize.",
            report.email
        ),
        Some("Open myaccount.google.com/permissions, review every connected app, revoke unknown ones, and keep 2-Step Verification enabled on all of them"),
    ));

    out
}