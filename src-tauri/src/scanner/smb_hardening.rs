use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $srv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue
            $wk = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -ErrorAction SilentlyContinue

            $guestEnabled = $false
            try { $guestEnabled = (Get-LocalUser -Name 'Guest' -ErrorAction Stop).Enabled } catch { $guestEnabled = $false }

            @{
                ServerSigningEnabled = if ($null -ne $srv.EnableSecuritySignature) { $srv.EnableSecuritySignature -eq 1 } else { $false }
                ServerSigningRequired = if ($null -ne $srv.RequireSecuritySignature) { $srv.RequireSecuritySignature -eq 1 } else { $false }
                ClientGuestAuth = if ($null -ne $wk.EnableGuestAuth) { $wk.EnableGuestAuth -eq 1 } else { $false }
                GuestAccountEnabled = [bool]$guestEnabled
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "smb_hardening".to_string(),
        name: "SMB Hardening".to_string(),
        description: "Verify SMB signing and guest access restrictions".to_string(),
        severity: Severity::High,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate SMB status".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query SMB hardening configuration".to_string());
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct SmbHardeningInfo {
                ServerSigningEnabled: bool,
                ServerSigningRequired: bool,
                ClientGuestAuth: bool,
                GuestAccountEnabled: bool,
            }

            let info: SmbHardeningInfo = match serde_json::from_str(&output) {
                Ok(i) => i,
                Err(_) => return fail(format!("Unexpected SMB hardening output: {}", output)),
            };

            let mut issues = Vec::new();
            let mut critical = false;

            if !info.ServerSigningEnabled {
                issues.push("SMB signing not enabled (server)".to_string());
            }
            if info.ClientGuestAuth {
                issues.push("Insecure guest authentication enabled (client)".to_string());
                critical = true;
            }
            if info.GuestAccountEnabled {
                issues.push("Guest account is enabled".to_string());
            }

            if issues.is_empty() {
                CheckResult {
                    id: "smb_hardening".to_string(),
                    name: "SMB Hardening".to_string(),
                    description: "Verify SMB signing and guest access restrictions".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: if info.ServerSigningRequired {
                        "SMB signing required, guest access disabled".to_string()
                    } else {
                        "SMB signing enabled, guest account disabled".to_string()
                    },
                    remediation: None,
                }
            } else if critical || !info.ServerSigningEnabled {
                CheckResult {
                    id: "smb_hardening".to_string(),
                    name: "SMB Hardening".to_string(),
                    description: "Verify SMB signing and guest access restrictions".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: issues.join("; "),
                    remediation: Some("Enable SMB signing: PowerShell (Admin) > Set-SmbServerConfiguration -EnableSecuritySignature $true; disable guest auth: Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters' -Name EnableGuestAuth -Value 0; disable Guest account: net user guest /active:no".to_string()),
                }
            } else {
                CheckResult {
                    id: "smb_hardening".to_string(),
                    name: "SMB Hardening".to_string(),
                    description: "Verify SMB signing and guest access restrictions".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: issues.join("; "),
                    remediation: Some("Require SMB signing: Set-SmbServerConfiguration -RequireSecuritySignature $true".to_string()),
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}