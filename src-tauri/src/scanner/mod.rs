pub mod windows_updates;
pub mod bitlocker;
pub mod defender;
pub mod firewall;
pub mod uac;
pub mod smb;
pub mod services;
pub mod audit;
pub mod passwords;
pub mod registry;
pub mod rdp;
pub mod secureboot;
pub mod smb_hardening;
pub mod wifi;
pub mod account_hardening;
pub mod smartscreen;
pub mod autorun;
pub mod ntlm;
pub mod ports;
pub mod bookmarks;
pub mod hidden_persistence;
pub mod suspicious_files;
pub mod browsers;

use crate::config::ScanConfig;
use crate::error::Result;
use crate::types::{CheckResult, CheckStatus, ScanResult, ScanSummary, Severity};
use chrono::Local;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tauri::Emitter;
use tokio::sync::Mutex;

type BoxedCheck = Pin<Box<dyn Future<Output = CheckResult> + Send>>;

/// Number of check results the Gmail audit produces (one per audit area).
const GMAIL_CHECK_COUNT: usize = 11;

/// Progress event emitted to the frontend as `scan-progress`.
#[derive(Clone, serde::Serialize)]
pub struct ScanProgress {
    /// "total" (scan started), "start" (a check began) or "done" (a check finished)
    pub phase: &'static str,
    pub name: String,
    pub done: usize,
    pub total: usize,
    /// Check id (matches CheckResult.id in the scan results), on "done" events
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// How long the check took in milliseconds, on "done" events
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Result status ("passed"/"failed"/"warning"/"skipped"/"error"), on "done" events
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Clone)]
pub struct Scanner {
    config: Arc<Mutex<ScanConfig>>,
}

impl Scanner {
    pub fn new(config: Arc<Mutex<ScanConfig>>) -> Self {
        Self { config }
    }

    /// Update the scan options at runtime (called when settings are saved).
    pub async fn update_config(&self, config: ScanConfig) {
        *self.config.lock().await = config;
    }

    pub async fn run_full_scan(&self, app: &tauri::AppHandle) -> Result<ScanResult> {
        let start = std::time::Instant::now();
        let config = self.config.lock().await.clone();

        let mut checks = Vec::new();

        // Build the list of enabled checks (label + future), then run them
        // all in parallel. Each spawned task emits "scan-progress" events so
        // the frontend can show real progress (X/Y checks done).
        // Each entry: (check id, display label, future). The id matches the
        // CheckResult.id values so the frontend can map durations back to rows.
        let mut tasks: Vec<(&'static str, &'static str, BoxedCheck)> = Vec::new();
        if config.check_windows_updates {
            tasks.push(("windows_updates", "Windows Updates", Box::pin(windows_updates::check())));
        }
        if config.check_bitlocker {
            tasks.push(("bitlocker", "BitLocker", Box::pin(bitlocker::check())));
        }
        if config.check_defender {
            tasks.push(("defender", "Windows Defender", Box::pin(defender::check())));
        }
        if config.check_firewall {
            tasks.push(("firewall", "Firewall", Box::pin(firewall::check())));
        }
        if config.check_uac {
            tasks.push(("uac", "UAC", Box::pin(uac::check())));
        }
        if config.check_smbv1 {
            tasks.push(("smbv1", "SMBv1", Box::pin(smb::check())));
        }
        if config.check_services {
            tasks.push(("services", "Services", Box::pin(services::check())));
        }
        if config.check_audit {
            tasks.push(("audit", "Audit Policy", Box::pin(audit::check())));
        }
        if config.check_passwords {
            tasks.push(("passwords", "Password Policy", Box::pin(passwords::check())));
        }
        if config.check_registry {
            tasks.push(("registry", "Registry Hardening", Box::pin(registry::check())));
        }
        if config.check_rdp {
            tasks.push(("rdp", "RDP Exposure", Box::pin(rdp::check())));
        }
        if config.check_secureboot {
            tasks.push(("secureboot", "Secure Boot & TPM", Box::pin(secureboot::check())));
        }
        if config.check_smb_hardening {
            tasks.push(("smb_hardening", "SMB Hardening", Box::pin(smb_hardening::check())));
        }
        if config.check_wifi {
            tasks.push(("wifi", "Wi-Fi Security", Box::pin(wifi::check())));
        }
        if config.check_account_hardening {
            tasks.push(("account_hardening", "Account Hardening", Box::pin(account_hardening::check())));
        }
        if config.check_smartscreen {
            tasks.push(("smartscreen", "SmartScreen", Box::pin(smartscreen::check())));
        }
        if config.check_autorun {
            tasks.push(("autorun", "AutoRun & AutoPlay", Box::pin(autorun::check())));
        }
        if config.check_ntlm {
            tasks.push(("ntlm", "NTLM Authentication", Box::pin(ntlm::check())));
        }
        if config.check_listening_ports {
            tasks.push(("listening_ports", "Listening Ports", Box::pin(ports::check())));
        }
        if config.check_browsers {
            tasks.push(("browsers", "Saved Browser Passwords", Box::pin(browsers::check())));
        }
        if config.check_bookmarks {
            tasks.push(("bookmarks", "Bookmark Safety", Box::pin(bookmarks::check())));
        }
        if config.check_suspicious_files {
            tasks.push(("suspicious_files", "Suspicious Files", Box::pin(suspicious_files::check())));
        }
        if config.check_hidden_persistence {
            tasks.push(("hidden_persistence", "Hidden Persistence", Box::pin(hidden_persistence::check())));
        }

        let gmail_connected = crate::gmail::is_connected();
        let total = tasks.len() + if gmail_connected { GMAIL_CHECK_COUNT } else { 0 };

        let _ = app.emit(
            "scan-progress",
            ScanProgress { phase: "total", name: String::new(), done: 0, total, id: None, elapsed_ms: None, status: None },
        );

        let done = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for (id, name, fut) in tasks {
            let app = app.clone();
            let done = done.clone();
            handles.push(tokio::spawn(async move {
                let _ = app.emit(
                    "scan-progress",
                    ScanProgress { phase: "start", name: name.to_string(), done: done.load(Ordering::SeqCst), total, id: None, elapsed_ms: None, status: None },
                );
                let check_start = std::time::Instant::now();
                let result = fut.await;
                let elapsed_ms = check_start.elapsed().as_millis() as u64;
                let status = format!("{:?}", result.status).to_lowercase();
                let n = done.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = app.emit(
                    "scan-progress",
                    ScanProgress { phase: "done", name: name.to_string(), done: n, total, id: Some(id.to_string()), elapsed_ms: Some(elapsed_ms), status: Some(status) },
                );
                result
            }));
        }

        // Gmail audit runs automatically when a Gmail account is connected
        // (one check per audit area, appended after the system checks)
        let gmail_handle = if gmail_connected {
            let app = app.clone();
            let done = done.clone();
            Some(tokio::spawn(async move {
                let _ = app.emit(
                    "scan-progress",
                    ScanProgress { phase: "start", name: "Gmail Audit".to_string(), done: done.load(Ordering::SeqCst), total, id: None, elapsed_ms: None, status: None },
                );
                let gmail_start = std::time::Instant::now();
                let results = crate::gmail::audit_checks().await;
                let elapsed_ms = gmail_start.elapsed().as_millis() as u64;
                let count = results.len();
                let n = done.fetch_add(count, Ordering::SeqCst) + count;
                // Worst status across the audit areas, for the live terminal line
                let status = if results.iter().any(|r| r.status == CheckStatus::Failed) {
                    "failed".to_string()
                } else if results.iter().any(|r| r.status == CheckStatus::Warning) {
                    "warning".to_string()
                } else if results.iter().all(|r| r.status == CheckStatus::Passed) {
                    "passed".to_string()
                } else {
                    "info".to_string()
                };
                let _ = app.emit(
                    "scan-progress",
                    ScanProgress { phase: "done", name: "Gmail Audit".to_string(), done: n, total, id: None, elapsed_ms: Some(elapsed_ms), status: Some(status) },
                );
                results
            }))
        } else {
            None
        };

        // Wait for all checks to complete
        for handle in handles {
            if let Ok(result) = handle.await {
                checks.push(result);
            }
        }
        if let Some(handle) = gmail_handle {
            if let Ok(results) = handle.await {
                checks.extend(results);
            }
        }

        let duration = start.elapsed();

        // Calculate summary
        let summary = self.calculate_summary(&checks);

        // Get system info
        let computer_name = hostname::get()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let user_name = whoami::username();

        Ok(ScanResult {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            computer_name,
            user_name,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            duration_ms: duration.as_millis() as u64,
            checks,
            summary,
        })
    }

    fn calculate_summary(&self, checks: &[CheckResult]) -> ScanSummary {
        let mut summary = ScanSummary {
            total: checks.len(),
            passed: 0,
            failed: 0,
            warnings: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            score: 100,
        };

        for check in checks {
            match check.status {
                CheckStatus::Passed => summary.passed += 1,
                CheckStatus::Failed => summary.failed += 1,
                CheckStatus::Warning => summary.warnings += 1,
                _ => {}
            }

            match check.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                _ => {}
            }

            // Weighted score deduction: severity drives the penalty weight
            let penalty = match check.status {
                CheckStatus::Failed => match check.severity {
                    Severity::Critical => 16,
                    Severity::High => 10,
                    Severity::Medium => 6,
                    Severity::Low => 3,
                    Severity::Info => 1,
                },
                CheckStatus::Warning => match check.severity {
                    Severity::Critical => 6,
                    Severity::High => 4,
                    Severity::Medium => 2,
                    Severity::Low => 1,
                    Severity::Info => 0,
                },
                CheckStatus::Error => 2,
                _ => 0,
            };
            summary.score = summary.score.saturating_sub(penalty);
        }

        summary
    }
}

// Helper functions for common operations
pub async fn run_powershell(script: &str) -> Result<String> {
    let output = tokio::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .await
        .map_err(|e| crate::error::ScannerError::PowerShellError(e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(crate::error::ScannerError::PowerShellError(stderr.to_string()));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn get_registry_dword(path: &str, name: &str) -> Result<Option<u32>> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey(path);
    match key {
        Ok(key) => {
            let value: std::result::Result<u32, _> = key.get_value(name);
            Ok(value.ok())
        }
        Err(_) => Ok(None),
    }
}