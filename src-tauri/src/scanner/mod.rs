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

use crate::config::ScanConfig;
use crate::error::Result;
use crate::types::{CheckResult, CheckStatus, ScanResult, ScanSummary, Severity};
use chrono::Local;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct Scanner {
    config: Arc<Mutex<ScanConfig>>,
}

impl Scanner {
    pub fn new(config: Arc<Mutex<ScanConfig>>) -> Self {
        Self { config }
    }

    pub async fn run_full_scan(&self) -> Result<ScanResult> {
        let start = std::time::Instant::now();
        let config = self.config.lock().await.clone();

        let mut checks = Vec::new();

        // Run all enabled checks in parallel where possible
        let mut handles = Vec::new();

        if config.check_windows_updates {
            handles.push(tokio::spawn(windows_updates::check()));
        }
        if config.check_bitlocker {
            handles.push(tokio::spawn(bitlocker::check()));
        }
        if config.check_defender {
            handles.push(tokio::spawn(defender::check()));
        }
        if config.check_firewall {
            handles.push(tokio::spawn(firewall::check()));
        }
        if config.check_uac {
            handles.push(tokio::spawn(uac::check()));
        }
        if config.check_smbv1 {
            handles.push(tokio::spawn(smb::check()));
        }
        if config.check_services {
            handles.push(tokio::spawn(services::check()));
        }
        if config.check_audit {
            handles.push(tokio::spawn(audit::check()));
        }
        if config.check_passwords {
            handles.push(tokio::spawn(passwords::check()));
        }
        if config.check_registry {
            handles.push(tokio::spawn(registry::check()));
        }
        if config.check_rdp {
            handles.push(tokio::spawn(rdp::check()));
        }
        if config.check_secureboot {
            handles.push(tokio::spawn(secureboot::check()));
        }
        if config.check_smb_hardening {
            handles.push(tokio::spawn(smb_hardening::check()));
        }
        if config.check_wifi {
            handles.push(tokio::spawn(wifi::check()));
        }
        if config.check_account_hardening {
            handles.push(tokio::spawn(account_hardening::check()));
        }
        if config.check_smartscreen {
            handles.push(tokio::spawn(smartscreen::check()));
        }
        if config.check_autorun {
            handles.push(tokio::spawn(autorun::check()));
        }
        if config.check_ntlm {
            handles.push(tokio::spawn(ntlm::check()));
        }
        if config.check_listening_ports {
            handles.push(tokio::spawn(ports::check()));
        }
        // Gmail audit runs automatically when a Gmail account is connected
        // (one check per audit area, appended after the system checks)
        let gmail_handle = if crate::gmail::is_connected() {
            Some(tokio::spawn(crate::gmail::audit_checks()))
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