use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $ss = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'ShellSmartScreenLevel' -ErrorAction SilentlyContinue
            $smartScreen = $ss.ShellSmartScreenLevel -eq 'Block'

            $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'EnableSmartScreen' -ErrorAction SilentlyContinue
            if ($null -ne $pol.EnableSmartScreen) { $smartScreen = [bool]($pol.EnableSmartScreen -ne 0) }

            $sbl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\ScriptBlockLogging' -ErrorAction SilentlyContinue
            $scriptBlockLogging = [bool]($sbl.EnableScriptBlockLogging -eq 1)

            $winrm = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
            $winrmRunning = [bool]($winrm -and $winrm.Status -eq 'Running')

            @{
                SmartScreen = [bool]$smartScreen
                ScriptBlockLogging = $scriptBlockLogging
                WinRmRunning = $winrmRunning
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "smartscreen".to_string(),
        name: "SmartScreen & Advanced Protection".to_string(),
        description: "SmartScreen, PowerShell ScriptBlock logging and WinRM exposure".to_string(),
        severity: Severity::Medium,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate results".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query SmartScreen configuration".to_string());
            }

            let parsed: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => return fail(format!("Unexpected SmartScreen output: {}", output)),
            };

            let smart_screen = parsed["SmartScreen"].as_bool().unwrap_or(false);
            let script_logging = parsed["ScriptBlockLogging"].as_bool().unwrap_or(false);
            let winrm_running = parsed["WinRmRunning"].as_bool().unwrap_or(false);

            let mut issues = Vec::new();
            if !smart_screen {
                issues.push("Windows SmartScreen disabled — no reputation check for downloads/apps".to_string());
            }
            if winrm_running {
                issues.push("WinRM service running — remote PowerShell management interface exposed".to_string());
            }
            if !script_logging {
                issues.push("PowerShell ScriptBlock logging disabled — reduced attack forensics".to_string());
            }

            if !smart_screen {
                CheckResult {
                    id: "smartscreen".to_string(),
                    name: "SmartScreen & Advanced Protection".to_string(),
                    description: "SmartScreen, PowerShell ScriptBlock logging and WinRM exposure".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: issues.join("; "),
                    remediation: Some("Enable SmartScreen via Windows Security app or registry (EnableSmartScreen=1, ShellSmartScreenLevel=Block)".to_string()),
                }
            } else if !issues.is_empty() {
                CheckResult {
                    id: "smartscreen".to_string(),
                    name: "SmartScreen & Advanced Protection".to_string(),
                    description: "SmartScreen, PowerShell ScriptBlock logging and WinRM exposure".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: issues.join("; "),
                    remediation: Some("Enable ScriptBlock logging (HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\ScriptBlockLogging, EnableScriptBlockLogging=1); stop WinRM if not needed (Disable-Service WinRM)".to_string()),
                }
            } else {
                CheckResult {
                    id: "smartscreen".to_string(),
                    name: "SmartScreen & Advanced Protection".to_string(),
                    description: "SmartScreen, PowerShell ScriptBlock logging and WinRM exposure".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "SmartScreen enabled, ScriptBlock logging on, WinRM stopped".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}