use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
            $autoLogon = [bool]($w.AutoAdminLogon -eq 1)
            $storedPass = -not [string]::IsNullOrEmpty([string]$w.DefaultPassword)

            $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
            $runAsPpl = [bool]($lsa.RunAsPPL -eq 1)

            $extraAdmins = @()
            try {
                $members = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop
                $current = $env:USERNAME
                foreach ($m in $members) {
                    $short = ($m.Name -split '\\')[-1]
                    if ($short -ne 'Administrator' -and $short -ne $current) { $extraAdmins += $short }
                }
            } catch { $extraAdmins = @() }

            @{
                AutoLogonEnabled = $autoLogon
                StoredPassword = $storedPass
                RunAsPplEnabled = $runAsPpl
                ExtraAdmins = @($extraAdmins)
            } | ConvertTo-Json -Depth 3
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "account_hardening".to_string(),
        name: "Account Hardening".to_string(),
        description: "Verify auto-login, credential storage and admin group hygiene".to_string(),
        severity: Severity::Medium,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate results".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query account configuration".to_string());
            }

            let parsed: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => return fail(format!("Unexpected account output: {}", output)),
            };

            let auto_logon = parsed["AutoLogonEnabled"].as_bool().unwrap_or(false);
            let stored_pass = parsed["StoredPassword"].as_bool().unwrap_or(false);
            let run_as_ppl = parsed["RunAsPplEnabled"].as_bool().unwrap_or(false);

            // PowerShell serializes single-element arrays as scalars — normalize
            let extra_admins: Vec<String> = match &parsed["ExtraAdmins"] {
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
                serde_json::Value::String(s) => vec![s.clone()],
                _ => Vec::new(),
            };

            let mut high = Vec::new();
            let mut medium = Vec::new();

            if auto_logon && stored_pass {
                high.push("Auto-login enabled with stored plaintext password (Winlogon\\DefaultPassword)".to_string());
            } else if auto_logon {
                medium.push("Auto-login enabled (session accessible without credentials)".to_string());
            }
            if !run_as_ppl {
                medium.push("LSA Protection (RunAsPPL) disabled — LSASS not protected from credential dumping".to_string());
            }
            if !extra_admins.is_empty() {
                medium.push(format!("Extra local admin account(s): {}", extra_admins.join(", ")));
            }

            if !high.is_empty() {
                CheckResult {
                    id: "account_hardening".to_string(),
                    name: "Account Hardening".to_string(),
                    description: "Verify auto-login, credential storage and admin group hygiene".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: high.join("; "),
                    remediation: Some("Disable auto-login: set AutoAdminLogon=0 and remove DefaultPassword from HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon; enable LSA Protection: RunAsPPL=1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa".to_string()),
                }
            } else if !medium.is_empty() {
                CheckResult {
                    id: "account_hardening".to_string(),
                    name: "Account Hardening".to_string(),
                    description: "Verify auto-login, credential storage and admin group hygiene".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: medium.join("; "),
                    remediation: Some("Enable RunAsPPL (LSA Protection) via registry or Group Policy; review local Administrators group membership".to_string()),
                }
            } else {
                CheckResult {
                    id: "account_hardening".to_string(),
                    name: "Account Hardening".to_string(),
                    description: "Verify auto-login, credential storage and admin group hygiene".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "No auto-login, LSA Protection enabled, admin group clean".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}