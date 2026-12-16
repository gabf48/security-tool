use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $expC = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue
            $expM = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue

            # NoDriveTypeAutoRun = 255 (0xFF) disables AutoRun for all drive types
            $autoRunDisabled = (($expC.NoDriveTypeAutoRun -eq 255) -or ($expM.NoDriveTypeAutoRun -eq 255))
            $autoPlayDisabled = (($expC.DisableAutoplay -eq 1) -or ($expM.DisableAutoplay -eq 1))

            @{
                AutoRunDisabled = [bool]$autoRunDisabled
                AutoPlayDisabled = [bool]$autoPlayDisabled
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "autorun".to_string(),
        name: "AutoRun & AutoPlay".to_string(),
        description: "Verify AutoRun/AutoPlay are disabled via policy".to_string(),
        severity: Severity::Medium,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate results".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query AutoRun configuration".to_string());
            }

            let parsed: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => return fail(format!("Unexpected AutoRun output: {}", output)),
            };

            let autorun_disabled = parsed["AutoRunDisabled"].as_bool().unwrap_or(false);
            let autoplay_disabled = parsed["AutoPlayDisabled"].as_bool().unwrap_or(false);

            if !autorun_disabled {
                CheckResult {
                    id: "autorun".to_string(),
                    name: "AutoRun & AutoPlay".to_string(),
                    description: "Verify AutoRun/AutoPlay are disabled via policy".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: "AutoRun not disabled by policy (NoDriveTypeAutoRun != 255) — legacy AutoRun paths may remain active for removable media".to_string(),
                    remediation: Some("Set NoDriveTypeAutoRun=255 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer (or via GPO: Computer Configuration > Administrative Templates > Windows Components > AutoPlay Policies)".to_string()),
                }
            } else if !autoplay_disabled {
                CheckResult {
                    id: "autorun".to_string(),
                    name: "AutoRun & AutoPlay".to_string(),
                    description: "Verify AutoRun/AutoPlay are disabled via policy".to_string(),
                    severity: Severity::Low,
                    status: CheckStatus::Warning,
                    details: "AutoRun disabled, but AutoPlay notifications are not fully disabled by policy".to_string(),
                    remediation: Some("Set DisableAutoplay=1 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer".to_string()),
                }
            } else {
                CheckResult {
                    id: "autorun".to_string(),
                    name: "AutoRun & AutoPlay".to_string(),
                    description: "Verify AutoRun/AutoPlay are disabled via policy".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "AutoRun and AutoPlay disabled via policy".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}