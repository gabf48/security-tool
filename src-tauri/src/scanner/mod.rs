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

use crate::config::ScanConfig;
use crate::error::Result;
use crate::types::{CheckResult, CheckStatus, ScanResult, ScanSummary, Severity};
use chrono::Local;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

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

        // Wait for all checks to complete
        for handle in handles {
            if let Ok(result) = handle.await {
                checks.push(result);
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

pub fn run_powershell_sync(script: &str) -> Result<String> {
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| crate::error::ScannerError::PowerShellError(e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(crate::error::ScannerError::PowerShellError(stderr.to_string()));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn get_registry_value(path: &str, name: &str) -> Result<Option<String>> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey(path);
    match key {
        Ok(key) => {
            let value: std::result::Result<String, _> = key.get_value(name);
            Ok(value.ok())
        }
        Err(_) => Ok(None),
    }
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